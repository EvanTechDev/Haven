import { encode as cborEncode } from "../cbor-compat";
import type { Sequencer, SeqEvent } from "./sequencer";

/**
 * Encodes and delivers firehose frames to connected WebSocket clients.
 *
 * Runs inside the Durable Object that holds the relay's WebSocket, so
 * nothing here may await slow I/O: a storage op that can't complete in
 * time makes Cloudflare reset the DO, dropping the firehose and
 * desyncing the relay.
 *
 * Ordering: every socket gets a per-socket delivery queue. Backfill
 * registers the socket (in "catching up" state) before replaying, and
 * live broadcasts that arrive during replay are queued behind the
 * backfill instead of overtaking it; frames are then flushed in seq
 * order with duplicates (seq already delivered) dropped. Without this,
 * a commit sequenced mid-backfill could reach the relay before older
 * backfilled events, and the relay would mark the repo desynced.
 */
export class Firehose {
	/** Sockets currently backfilling, with their queued live events. */
	private catchingUp = new Map<WebSocket, SeqEvent[]>();

	constructor(
		private sequencer: Sequencer,
		private getWebSockets: () => WebSocket[],
	) {}

	private encodeFrame(header: object, body: object): Uint8Array {
		const headerBytes = cborEncode(header as any);
		const bodyBytes = cborEncode(body as any);
		const frame = new Uint8Array(headerBytes.length + bodyBytes.length);
		frame.set(headerBytes, 0);
		frame.set(bodyBytes, headerBytes.length);
		return frame;
	}

	private encodeEventFrame(event: SeqEvent): Uint8Array {
		return this.encodeFrame({ op: 1, t: `#${event.type}` }, event.event);
	}

	private encodeErrorFrame(error: string, message: string): Uint8Array {
		return this.encodeFrame({ op: -1 }, { error, message });
	}

	private encodeInfoFrame(name: string, message: string): Uint8Array {
		return this.encodeFrame({ op: 1, t: "#info" }, { name, message });
	}

	private socketCursor(ws: WebSocket): number {
		try {
			const attachment = ws.deserializeAttachment() as {
				cursor?: number;
			} | null;
			return attachment?.cursor ?? 0;
		} catch {
			return 0;
		}
	}

	private setSocketCursor(ws: WebSocket, cursor: number): void {
		try {
			const attachment = (ws.deserializeAttachment() ?? {}) as {
				cursor: number;
			};
			attachment.cursor = cursor;
			ws.serializeAttachment(attachment);
		} catch {
			// Socket already gone; delivery errors surface on send.
		}
	}

	/** Send one event if it is newer than everything this socket saw. */
	private deliver(ws: WebSocket, event: SeqEvent): void {
		if (event.seq <= this.socketCursor(ws)) return;
		ws.send(this.encodeEventFrame(event));
		this.setSocketCursor(ws, event.seq);
	}

	/**
	 * Backfill firehose events from a cursor, paging until caught up —
	 * a single page would silently skip every event past the page size
	 * for a relay reconnecting after a long outage. Live broadcasts
	 * during the replay queue behind it (see class comment).
	 */
	async backfill(ws: WebSocket, cursor: number): Promise<void> {
		const latestSeq = this.sequencer.getLatestSeq();
		if (cursor > latestSeq) {
			ws.send(this.encodeErrorFrame("FutureCursor", "Cursor is in the future"));
			ws.close(1008, "FutureCursor");
			return;
		}

		const earliestSeq = this.sequencer.getEarliestSeq();
		let effectiveCursor = cursor;
		if (earliestSeq !== null && cursor < earliestSeq - 1) {
			ws.send(
				this.encodeInfoFrame(
					"OutdatedCursor",
					"Requested cursor exceeded retention window; some events skipped",
				),
			);
			effectiveCursor = earliestSeq - 1;
		}

		// Register for queueing before replaying so broadcasts that land
		// mid-replay cannot overtake older backfilled events.
		const queued: SeqEvent[] = [];
		this.catchingUp.set(ws, queued);
		try {
			this.setSocketCursor(ws, effectiveCursor);
			let pageCursor = effectiveCursor;
			for (;;) {
				const events = await this.sequencer.getEventsSince(pageCursor, 500);
				if (events.length === 0) break;
				for (const event of events) {
					this.deliver(ws, event);
					pageCursor = event.seq;
				}
				if (events.length < 500) break;
			}
			// Flush live events that arrived during replay, in seq order,
			// dropping any the replay already covered.
			queued.sort((a, b) => a.seq - b.seq);
			for (const event of queued) this.deliver(ws, event);
		} finally {
			this.catchingUp.delete(ws);
		}
	}

	/**
	 * Broadcast a sequenced event to all connected firehose clients.
	 * Sockets still backfilling get it queued behind their replay.
	 */
	async broadcast(event: SeqEvent): Promise<void> {
		for (const ws of this.getWebSockets()) {
			const queued = this.catchingUp.get(ws);
			if (queued) {
				queued.push(event);
				continue;
			}
			try {
				this.deliver(ws, event);
			} catch (e) {
				console.error("Error broadcasting to WebSocket:", e);
			}
		}
	}
}
