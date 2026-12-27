import { randomUUID, createHash } from 'node:crypto';
import { mkdirSync, openSync, closeSync, fsyncSync, renameSync, writeFileSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
export const uid = () => randomUUID();
export const hash = v => createHash('sha256').update(v).digest('hex');
export function fail(code, status=400) { throw Object.assign(new Error(code), {code, status}); }
export function atomic(path, value) {
  mkdirSync(dirname(path), {recursive:true, mode:0o700});
  const tmp = `${path}.${uid()}.tmp`;
  try {
    const fd=openSync(tmp, 'wx', 0o600);
    try { writeFileSync(fd, JSON.stringify(value)); fsyncSync(fd); } finally {closeSync(fd);}
    renameSync(tmp,path);
    const dir=openSync(dirname(path),'r'); try {fsyncSync(dir);} finally {closeSync(dir);}
  } finally {try {unlinkSync(tmp);} catch {}}
}
export function text(v, max=100000) { if(typeof v!=='string'||v.length>max) fail('INVALID_TEXT'); return v; }
