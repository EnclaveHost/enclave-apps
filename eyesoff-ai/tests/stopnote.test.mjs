import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// The note under a reply the engine ended early (stopReasonNote), run from chat.html itself.
const html = readFileSync(new URL('../src/chat.html', import.meta.url), 'utf8');
const begin = html.indexOf('function stopReasonNote(');
const end = html.indexOf('\n}\n', begin) + 3;
assert.ok(begin > 0 && end > begin, 'stopReasonNote found in chat.html');
const ctx = vm.createContext({});
vm.runInContext(html.slice(begin, end) + '\nglobalThis.stopReasonNote = stopReasonNote;', ctx);
const { stopReasonNote } = ctx;

test('a loop-guard stop and a length stop get a note; a finished reply does not', () => {
  assert.equal(stopReasonNote({ finish_reason: 'repetition', tokens: 2990 }), 'Stopped: the model started repeating itself.');
  assert.equal(stopReasonNote({ finish_reason: 'length', tokens: 16384 }), 'Stopped: the reply reached its length limit (16384 tokens).');
  assert.equal(stopReasonNote({ finish_reason: 'length' }), 'Stopped: the reply reached its length limit.');
  assert.equal(stopReasonNote({ finish_reason: 'stop', tokens: 1900 }), null);
  assert.equal(stopReasonNote(null), null);
  assert.equal(stopReasonNote({}), null);
});

test('the note is pushed as a notice right after the reply, and notices never reach the model', () => {
  const push = html.indexOf('const stopNote = stopReasonNote(meta);');
  assert.ok(push > html.indexOf('chat.messages.push({ role: "assistant", content: reply, meta'), 'after the assistant reply');
  assert.ok(html.includes('chat.messages.filter((m) => m.role === "user" || m.role === "assistant")'), 'buildPayload sends user/assistant only');
});
