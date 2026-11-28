import { describe, expect, it } from 'vitest';
import { formatBytes, joinPath, parentPath, timeAgo } from './api';

describe('formatBytes', () => {
  it('scales units', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1023)).toBe('1023 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(5 * 1024 ** 3)).toBe('5.0 GB');
  });
});

describe('paths', () => {
  it('joins and splits Lockers paths', () => {
    expect(joinPath('/', 'a.txt')).toBe('/a.txt');
    expect(joinPath('/docs', 'a.txt')).toBe('/docs/a.txt');
    expect(parentPath('/docs/a.txt')).toBe('/docs');
    expect(parentPath('/docs')).toBe('/');
    expect(parentPath('/')).toBe('/');
  });
});

describe('timeAgo', () => {
  const now = Date.parse('2026-11-28T12:00:00Z');
  it('describes recent and old times', () => {
    expect(timeAgo('2026-11-28T11:59:40Z', now)).toBe('just now');
    expect(timeAgo('2026-11-28T11:30:00Z', now)).toBe('30 min ago');
    expect(timeAgo('2026-11-28T09:00:00Z', now)).toBe('3 h ago');
    expect(timeAgo('2026-11-25T12:00:00Z', now)).toBe('3 d ago');
  });
  it('treats the zero time as never', () => {
    expect(timeAgo('0001-01-01T00:00:00Z', now)).toBe('never');
    expect(timeAgo('1970-01-01T00:00:00Z', now)).toBe('never');
  });
});
