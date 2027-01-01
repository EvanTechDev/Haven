import { encode as cborEncode, decode as cborDecode } from "../cbor-compat";
import { CID } from "@atproto/lex-data";
import { blocksToCarFile, BlockMap } from "@atproto/repo";
import type { RecordWriteOp } from "@atproto/repo";

/**
 * Commit event payload for the firehose
 */
export interface CommitEvent {
	seq: number;
	rebase: boolean;
	tooBig: boolean;
	repo: string;
	commit: CID;
	rev: string;
	since: string | null;
	prevData: CID | null;
	blocks: Uint8Array;
	ops: RepoOp[];
	blobs: CID[];
	time: string;
}

/**
 * Identity event payload for the firehose
 */
export interface IdentityEvent {
	seq: number;
	did: string;
	handle?: string;
	time: string;
}

/**
 * Sync event payload — broadcast after operations that change repo state
 * without a commit diff (rebase, key rotation, repo import).
 * `blocks` is a CAR containing just the current commit block.
 */
export interface SyncEvent {
	seq: number;
	did: string;
	rev: string;
	blocks: Uint8Array;
	time: string;
}

/**
 * Account event payload — broadcast on activation, deactivation, takedown,
 * or deletion. `status` is omitted when active=true.
 */
export type AccountStatus =
	"takendown" | "suspended" | "deleted" | "deactivated";

export interface AccountEvent {
	seq: number;
	did: string;
	active: boolean;
	status?: AccountStatus;
	time: string;
}

/**
 * Repository operation in a commit
 */
export interface RepoOp {
	action: "create" | "update" | "delete";
	path: string;
	cid: CID | null;
	prev?: CID;
}

/**
 * Sequenced commit event wrapper
 */
export interface SeqCommitEvent {
	seq: number;
	type: "commit";
	event: CommitEvent;
	time: string;
}

/**
 * Sequenced identity event wrapper
 */
export interface SeqIdentityEvent {
	seq: number;
	type: "identity";
	event: IdentityEvent;
	time: string;
}

/**
 * Sequenced sync event wrapper
 */
export interface SeqSyncEvent {
	seq: number;
	type: "sync";
	event: SyncEvent;
	time: string;
}

/**
 * Sequenced account event wrapper
 */
export interface SeqAccountEvent {
	seq: number;
	type: "account";
	event: AccountEvent;
	time: string;
}

/**
 * Sequenced event (commit, identity, sync, or account)
 */
export type SeqEvent =
	SeqCommitEvent | SeqIdentityEvent | SeqSyncEvent | SeqAccountEvent;

/**
 * Data needed to sequence a commit. Pass `newBlocks` and `relevantBlocks`
 * from @atproto/repo's CommitData; both are needed in the CAR slice so
 * relays can run the sync 1.1 MST inversion check.
 */
export interface CommitData {
	did: string;
	commit: CID;
	rev: string;
	since: string | null;
	prevData: CID | null;
	newBlocks: BlockMap;
	relevantBlocks: BlockMap;
	ops: Array<RecordWriteOp & { cid?: CID | null; prev?: CID }>;
}

/**
 * Data needed to sequence a sync event.
 */
export interface SyncEventData {
	did: string;
	rev: string;
	cid: CID;
	blocks: BlockMap;
}

/**
 * Sequencer manages the firehose event log.
 *
 * Stores commit events in SQLite and provides methods for:
 * - Sequencing new commits, identity, sync, and account events
 * - Backfilling events from a cursor
 * - Getting the latest sequence number
 */
export class Sequencer {
	/**
	 * @param transactionSync Durable Object storage transaction runner,
	 * when available: multi-statement writes (sequenceExternal's
	 * insert + dedupe row) run atomically so a crash between them
	 * cannot leave an event that dedupe does not know about (it would
	 * be re-ingested under a second global seq on retry).
	 */
	constructor(
		private sql: SqlStorage,
		private transactionSync?: <T>(fn: () => T) => T,
	) {}

	/**
	 * Add a commit to the firehose sequence.
	 * Returns the complete sequenced event for broadcasting.
	 */
	async sequenceCommit(data: CommitData): Promise<SeqCommitEvent> {
		// Sync 1.1: CAR slice must contain both newly created blocks AND the
		// MST covering proof for the touched paths so consumers can invert
		// the MST and verify the commit without re-fetching the repo.
		const blocksToSend = new BlockMap();
		blocksToSend.addMap(data.newBlocks);
		blocksToSend.addMap(data.relevantBlocks);

		const carBytes = await blocksToCarFile(data.commit, blocksToSend);
		const time = new Date().toISOString();

		const eventPayload: Omit<CommitEvent, "seq"> = {
			repo: data.did,
			commit: data.commit,
			rev: data.rev,
			since: data.since,
			prevData: data.prevData,
			blocks: carBytes,
			ops: data.ops.map((op): RepoOp => {
				const out: RepoOp = {
					action: op.action as "create" | "update" | "delete",
					path: `${op.collection}/${op.rkey}`,
					cid: ("cid" in op && op.cid ? op.cid : null) as CID | null,
				};
				if (op.prev) out.prev = op.prev;
				return out;
			}),
			rebase: false,
			tooBig: false,
			blobs: [],
			time,
		};

		const payload = cborEncode(eventPayload);
		const result = this.sql
			.exec(
				`INSERT INTO firehose_events (event_type, payload)
       VALUES ('commit', ?)
       RETURNING seq`,
				payload,
			)
			.one();

		const seq = result.seq as number;

		return {
			seq,
			type: "commit",
			event: {
				...eventPayload,
				seq,
			},
			time,
		};
	}

	/**
	 * Add an identity event to the firehose.
	 * `handle` is optional per sync 1.1; presence does not signal change.
	 */
	async sequenceIdentity(input: {
		did: string;
		handle?: string;
	}): Promise<SeqIdentityEvent> {
		const time = new Date().toISOString();

		const eventPayload: Omit<IdentityEvent, "seq"> = {
			did: input.did,
			time,
			...(input.handle ? { handle: input.handle } : {}),
		};

		const payload = cborEncode(eventPayload);
		const result = this.sql
			.exec(
				`INSERT INTO firehose_events (event_type, payload)
       VALUES ('identity', ?)
       RETURNING seq`,
				payload,
			)
			.one();

		const seq = result.seq as number;

		return {
			seq,
			type: "identity",
			event: { ...eventPayload, seq },
			time,
		};
	}

	/**
	 * Add a sync event to the firehose.
	 * Used after repo state changes that don't produce a commit diff
	 * (import, rebase, key rotation, account activation).
	 */
	async sequenceSync(data: SyncEventData): Promise<SeqSyncEvent> {
		const carBytes = await blocksToCarFile(data.cid, data.blocks);
		const time = new Date().toISOString();

		const eventPayload: Omit<SyncEvent, "seq"> = {
			did: data.did,
			rev: data.rev,
			blocks: carBytes,
			time,
		};

		const payload = cborEncode(eventPayload);
		const result = this.sql
			.exec(
				`INSERT INTO firehose_events (event_type, payload)
       VALUES ('sync', ?)
       RETURNING seq`,
				payload,
			)
			.one();

		const seq = result.seq as number;

		return {
			seq,
			type: "sync",
			event: { ...eventPayload, seq },
			time,
		};
	}

	/**
	 * Add an account status event to the firehose.
	 */
	async sequenceAccount(input: {
		did: string;
		active: boolean;
		status?: AccountStatus;
	}): Promise<SeqAccountEvent> {
		const time = new Date().toISOString();

		const eventPayload: Omit<AccountEvent, "seq"> = {
			did: input.did,
			active: input.active,
			time,
			...(input.status ? { status: input.status } : {}),
		};

		const payload = cborEncode(eventPayload);
		const result = this.sql
			.exec(
				`INSERT INTO firehose_events (event_type, payload)
       VALUES ('account', ?)
       RETURNING seq`,
				payload,
			)
			.one();

		const seq = result.seq as number;

		return {
			seq,
			type: "account",
			event: { ...eventPayload, seq },
			time,
		};
	}

	initSchema(): void {
		this.sql.exec(`
			CREATE TABLE IF NOT EXISTS firehose_events (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				event_type TEXT NOT NULL,
				payload BLOB NOT NULL,
				created_at TEXT NOT NULL DEFAULT (datetime('now'))
			);
			CREATE TABLE IF NOT EXISTS firehose_dedupe (
				did TEXT NOT NULL,
				local_seq INTEGER NOT NULL,
				global_seq INTEGER NOT NULL,
				PRIMARY KEY (did, local_seq)
			);
		`);
	}

	getEventPayload(seq: number): { type: string; payload: Uint8Array } | null {
		const row = this.sql
			.exec(
				"SELECT event_type, payload FROM firehose_events WHERE seq = ?",
				seq,
			)
			.toArray()[0];
		if (!row) return null;
		return {
			type: row.event_type as string,
			payload: new Uint8Array(row.payload as ArrayBuffer),
		};
	}

	getEventPayloadsSince(
		cursor: number,
		limit = 500,
	): Array<{ seq: number; type: string; payload: Uint8Array }> {
		return this.sql
			.exec(
				`SELECT seq, event_type, payload FROM firehose_events
				 WHERE seq > ? ORDER BY seq ASC LIMIT ?`,
				cursor,
				limit,
			)
			.toArray()
			.map((row) => ({
				seq: row.seq as number,
				type: row.event_type as string,
				payload: new Uint8Array(row.payload as ArrayBuffer),
			}));
	}

	maxForwardedLocalSeq(did: string): number {
		this.initSchema();
		const row = this.sql
			.exec(
				"SELECT MAX(local_seq) as seq FROM firehose_dedupe WHERE did = ?",
				did,
			)
			.one();
		return (row?.seq as number) ?? 0;
	}

	/**
	 * Ingest an event sequenced by a tenant account DO, assigning the next
	 * global seq. Idempotent on (did, localSeq): replays return the
	 * original global seq without inserting or broadcasting again.
	 */
	sequenceExternal(
		did: string,
		localSeq: number,
		type: string,
		payload: Uint8Array,
	): { seq: number; duplicate: boolean } {
		this.initSchema();
		const run = (): { seq: number; duplicate: boolean } => {
			const existing = this.sql
				.exec(
					"SELECT global_seq FROM firehose_dedupe WHERE did = ? AND local_seq = ?",
					did,
					localSeq,
				)
				.toArray()[0];
			if (existing) {
				return { seq: existing.global_seq as number, duplicate: true };
			}
			const result = this.sql
				.exec(
					"INSERT INTO firehose_events (event_type, payload) VALUES (?, ?) RETURNING seq",
					type,
					payload,
				)
				.one();
			const seq = result.seq as number;
			this.sql.exec(
				"INSERT INTO firehose_dedupe (did, local_seq, global_seq) VALUES (?, ?, ?)",
				did,
				localSeq,
				seq,
			);
			return { seq, duplicate: false };
		};
		return this.transactionSync ? this.transactionSync(run) : run();
	}

	/**
	 * Get events from a cursor position.
	 * Returns up to `limit` events after the cursor.
	 * Skips identity events that have empty payloads.
	 */
	async getEventsSince(cursor: number, limit = 100): Promise<SeqEvent[]> {
		const events: SeqEvent[] = [];
		let pageCursor = cursor;
		// Page internally: rows that decode to nothing (legacy empty
		// identity payloads) must not shrink the page and make callers
		// believe they are caught up while later events exist.
		while (events.length < limit) {
			const want = limit - events.length;
			const rows = this.sql
				.exec(
					`SELECT seq, event_type, payload, created_at
					 FROM firehose_events
					 WHERE seq > ?
					 ORDER BY seq ASC
					 LIMIT ?`,
					pageCursor,
					want,
				)
				.toArray();
			if (rows.length === 0) break;
			for (const row of rows) {
				const eventType = row.event_type as string;
				const payload = new Uint8Array(row.payload as ArrayBuffer);
				const seq = row.seq as number;
				const time = row.created_at as string;
				pageCursor = seq;
				if (payload.length === 0) continue;
				const decoded = cborDecode(payload) as Record<string, unknown>;
				const type =
					eventType === "identity" ||
					eventType === "sync" ||
					eventType === "account"
						? eventType
						: "commit";
				events.push({
					seq,
					type,
					event: { ...decoded, seq },
					time,
				} as SeqEvent);
			}
			if (rows.length < want) break;
		}
		return events;
	}

	/**
	 * Get the latest sequence number.
	 * Returns 0 if no events have been sequenced yet.
	 */
	getLatestSeq(): number {
		const result = this.sql
			.exec("SELECT MAX(seq) as seq FROM firehose_events")
			.one();
		return (result?.seq as number) ?? 0;
	}

	/**
	 * Get the earliest sequence number still in the log.
	 * Used to detect cursors that fall before the backfill window
	 * (so the firehose can send an OutdatedCursor info frame).
	 */
	getEarliestSeq(): number | null {
		const result = this.sql
			.exec("SELECT MIN(seq) as seq FROM firehose_events")
			.one();
		const seq = result?.seq;
		return typeof seq === "number" ? seq : null;
	}

	/**
	 * Prune old events to keep the log from growing indefinitely.
	 * Keeps the most recent `keepCount` events.
	 */
	async pruneOldEvents(
		keepCount = 10000,
		maxPruneSeq?: number,
	): Promise<number> {
		const latest = this.getLatestSeq();
		let threshold = latest - keepCount;
		if (maxPruneSeq !== undefined) threshold = Math.min(threshold, maxPruneSeq);
		if (threshold <= 0) return 0;
		const result = this.sql.exec(
			"DELETE FROM firehose_events WHERE seq <= ?",
			threshold,
		);
		return result.rowsWritten;
	}

	/**
	 * Prune the aggregated log and its dedupe index. Keeps the highest
	 * pruned dedupe row per DID so maxForwardedLocalSeq (the catch-up
	 * cursor) never moves backwards and pruned events are not re-ingested.
	 * Account-side watermarks additionally prevent re-forwarding.
	 */
	pruneAggregated(keepCount = 10000): number {
		this.initSchema();
		const threshold = this.getLatestSeq() - keepCount;
		if (threshold <= 0) return 0;
		const result = this.sql.exec(
			"DELETE FROM firehose_events WHERE seq <= ?",
			threshold,
		);
		this.sql.exec(
			`DELETE FROM firehose_dedupe
			 WHERE global_seq <= ?
			   AND (did, local_seq) NOT IN (
			     SELECT did, MAX(local_seq) FROM firehose_dedupe
			     WHERE global_seq <= ? GROUP BY did
			   )`,
			threshold,
			threshold,
		);
		return result.rowsWritten;
	}
}
