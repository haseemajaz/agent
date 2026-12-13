// Deny/ask/exclude permission rules name the commands they block or gate;
// they are not commands that run, so blank their values (preserving length
// and line numbers) before shell scanning. Allow rules and hooks stay
// visible: those really can execute. Codex prefix_rule entries with a
// "forbidden" or "prompt" decision are masked the same way, while an
// "allow" decision stays visible.
export function maskDenyAskRules(text) {
  const src = String(text ?? '');
  const chars = src.split('');
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i++) {
      if (chars[i] !== '\n' && chars[i] !== '\r') chars[i] = ' ';
    }
  };
  const scanString = (i) => {
    const quote = src[i];
    i++;
    while (i < src.length) {
      if (src[i] === '\\') { i += 2; continue; }
      if (src[i] === quote) return i + 1;
      if (src[i] === '\n' && quote !== '`') return i;
      i++;
    }
    return i;
  };
  const scanBalanced = (i) => {
    const close = { '[': ']', '{': '}', '(': ')' }[src[i]];
    const open = src[i];
    let depth = 0;
    while (i < src.length) {
      const c = src[i];
      if (c === '"' || c === "'" || c === '`') { i = scanString(i); continue; }
      if (c === open) depth++;
      else if (c === close) { depth--; if (!depth) return i + 1; }
      i++;
    }
    return i;
  };
  const maskValue = (i, keyIndent) => {
    while (src[i] === ' ' || src[i] === '\t') i++;
    if (src[i] === '[' || src[i] === '{') { blank(i, scanBalanced(i)); return; }
    if (src[i] === '"' || src[i] === "'" || src[i] === '`') { blank(i, scanString(i)); return; }
    if (i >= src.length || src[i] === '\n' || src[i] === '\r') {
      // YAML block value: blank the indented lines that follow the key.
      let lineStart = src.indexOf('\n', i);
      if (lineStart === -1) return;
      lineStart++;
      while (lineStart < src.length) {
        let lineEnd = src.indexOf('\n', lineStart);
        if (lineEnd === -1) lineEnd = src.length;
        const line = src.slice(lineStart, lineEnd);
        const indent = line.match(/^[ \t]*/)[0].length;
        if (!line.trim()) { lineStart = lineEnd + 1; continue; }
        if (indent <= keyIndent && !/^[ \t]*-\s/.test(line)) break;
        blank(lineStart, lineEnd);
        lineStart = lineEnd + 1;
      }
      return;
    }
    let end = src.indexOf('\n', i);
    if (end === -1) end = src.length;
    blank(i, end);
  };
  const keyRe = /(?:^|[\s{,])(["']?)(?:deny|ask|exclude|excluded[-_]?tools|exclude[-_]?tools|disallowed[-_]?tools|blocklist|denylist)\1[ \t]*[:=]/gim;
  for (const m of src.matchAll(keyRe)) {
    const lineStart = src.lastIndexOf('\n', m.index) + 1;
    const keyIndent = src.slice(lineStart).match(/^[ \t]*/)[0].length;
    maskValue(m.index + m[0].length, keyIndent);
  }
  for (const m of src.matchAll(/\bprefix_rule[ \t]*\(/g)) {
    const open = m.index + m[0].length - 1;
    const end = scanBalanced(open);
    const segment = src.slice(open, end);
    if (/decision[ \t]*=[ \t]*["'](?:forbidden|prompt)["']/.test(segment)) blank(m.index, end);
  }
  return chars.join('');
}
