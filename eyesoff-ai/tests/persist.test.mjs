import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';

// While a reply streams persist() is called per token; the page must not write
// the whole transcript each time (a long agent chat killed the tab that way).
// Run from chat.html itself: the throttle, with the IndexedDB write stubbed.
const html = readFileSync(new URL('../src/chat.html', import.meta.url), 'utf8');
const begin = html.indexOf('const PERSIST_STREAM_MS');
const end = html.indexOf('function persistNow(chat) {');
assert.ok(begin > 0 && end > begin, 'the persist throttle is found in chat.html');

function page() {
  const writes = [];
  const hooks = {};
  const ctx = vm.createContext({
    state: { chats: [] },
    persistNow: (chat) => writes.push(chat.streaming ? chat.streaming.reply : 'final'),
    addEventListener: (name, fn) => { hooks[name] = fn; },
    setTimeout, clearTimeout, Date, Map,
  });
  vm.runInContext(html.slice(begin, end) + '\nObject.assign(globalThis, { persist, persistDue });', ctx);
  return { ctx, writes, hooks };
}

test('streaming saves coalesce: the first at once, then one per interval with the latest state', () => {
  mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_800_000_000_000 });
  try {
    const { ctx, writes } = page();
    const chat = { id: 'c', streaming: { reply: 'a' } };
    ctx.state.chats.push(chat);
    ctx.persist(chat);
    assert.deepEqual(writes, ['a'], 'the first save is immediate');
    for (const r of ['ab', 'abc', 'abcd']) { chat.streaming.reply = r; ctx.persist(chat); }
    assert.deepEqual(writes, ['a'], 'tokens inside the interval do not write');
    mock.timers.tick(2000);
    assert.deepEqual(writes, ['a', 'abcd'], 'one write, carrying the latest text');
  } finally { mock.timers.reset(); }
});

test('the end of a turn flushes in full and cancels the pending save', () => {
  mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_800_000_000_000 });
  try {
    const { ctx, writes } = page();
    const chat = { id: 'c', streaming: { reply: 'a' } };
    ctx.state.chats.push(chat);
    ctx.persist(chat);
    chat.streaming.reply = 'ab'; ctx.persist(chat);
    chat.streaming = null;
    ctx.persist(chat);
    assert.deepEqual(writes, ['a', 'final']);
    mock.timers.tick(5000);
    assert.deepEqual(writes, ['a', 'final'], 'no stale write after the final one');
  } finally { mock.timers.reset(); }
});

test('a deleted chat is not written back, and pagehide flushes what is pending', () => {
  mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1_800_000_000_000 });
  try {
    const { ctx, writes, hooks } = page();
    const gone = { id: 'g', streaming: { reply: 'x' } };
    const kept = { id: 'k', streaming: { reply: 'y' } };
    ctx.state.chats.push(gone, kept);
    ctx.persist(gone); ctx.persist(kept);
    gone.streaming.reply = 'xx'; ctx.persist(gone);
    kept.streaming.reply = 'yy'; ctx.persist(kept);
    ctx.state.chats.splice(0, 1);   // `gone` is deleted
    hooks.pagehide();
    assert.deepEqual(writes, ['x', 'y', 'yy']);
    mock.timers.tick(5000);
    assert.deepEqual(writes, ['x', 'y', 'yy'], 'the timers were cleared');
  } finally { mock.timers.reset(); }
});
