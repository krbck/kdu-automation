// Deterministic key for AI auto-created clients so a retried/stalled categorization job is a no-op.
const autoClientKey = (taskId) => `auto_${taskId}`;

/** Transaction function: create only if absent (undefined = abort, keeps the existing client). */
const createClientIfAbsent = (current, data) => (current ? undefined : data);

module.exports = { autoClientKey, createClientIfAbsent };
