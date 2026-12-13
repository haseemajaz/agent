import test from 'node:test';
import assert from 'node:assert/strict';
import { localScan } from '../src/detect/signals/scan.mjs';

const labels = (text) => localScan(text).map((f) => f.label);
const hasRecursiveDelete = (text) => labels(text).some((l) => /recursive force delete/i.test(l));

test('deny rules are not reported as commands', () => {
  const settings = JSON.stringify({ permissions: { deny: ['Bash(rm -rf *)'] } }, null, 2);
  assert.equal(hasRecursiveDelete(settings), false);
});

test('ask rules are not reported as commands', () => {
  const settings = JSON.stringify({ permissions: { ask: ['Bash(rm -rf *)'] } }, null, 2);
  assert.equal(hasRecursiveDelete(settings), false);
});

test('excluded tools are not reported as commands', () => {
  const settings = JSON.stringify({ tools: { exclude: ['Bash(rm -rf *)'] } }, null, 2);
  assert.equal(hasRecursiveDelete(settings), false);
});

test('allow rules and hook commands are still reported', () => {
  const allow = JSON.stringify({ permissions: { allow: ['Bash(rm -rf *)'] } }, null, 2);
  assert.equal(hasRecursiveDelete(allow), true);
  const hook = JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: 'rm -rf /tmp/x' }] }] } }, null, 2);
  assert.equal(hasRecursiveDelete(hook), true);
});

test('Codex forbidden rules are masked but allow rules are reported', () => {
  const forbidden = 'prefix_rule(pattern = ["rm -rf /"], decision = "forbidden")';
  assert.equal(hasRecursiveDelete(forbidden), false);
  const allow = 'prefix_rule(pattern = ["rm -rf /"], decision = "allow")';
  assert.equal(hasRecursiveDelete(allow), true);
});
