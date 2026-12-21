# ADR-0024: Optional write-ahead delivery for usage events

Status: Accepted
Date: 2026-12-05

## Context

[ADR-0005](0005-generic-opt-in-plugin-boundaries.md) keeps usage export off the request path and makes disk spooling optional. Spilling only after a failed send or during shutdown cannot recover a batch when the gateway process dies while the receiver is handling it. Writing every event to disk from the request hook would make inference wait for local storage.

## Decision

Keep the memory-first default. In write-ahead mode, the [delivery worker](../../plugins/usage/queue/queue.go) writes the batch to the existing SQLite spool before sending it. New events go behind waiting rows so a restart or outage does not reorder the replay. Keep the spool open between batches to avoid recreating it at each flush. If a batch cannot be written and there is no waiting backlog, try sending from memory so a full or failed spool does not stop delivery to a healthy receiver.

## Consequences

Only batches written to the spool survive process loss; events still in memory and sends that could not be spooled do not. A receiver can see an event again if the process dies after delivery but before removing its spool row. Receivers that require unique events must deduplicate by event ID. The [queue tests](../../plugins/usage/queue/queue_test.go) cover killing the process during delivery, replay order, and a full spool with a healthy receiver.
