import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest';
import { createLogger } from '../../utils/logger.js';

// The logger is silent when NODE_ENV=test — capture requires unsetting it.
describe('logger contract', () => {
  let savedEnv;
  let lines;
  beforeEach(() => {
    savedEnv = process.env.NODE_ENV;
    delete process.env.NODE_ENV;
    lines = [];
    vi.spyOn(console, 'log').mockImplementation((s) => lines.push(String(s)));
    vi.spyOn(console, 'warn').mockImplementation((s) => lines.push(String(s)));
    vi.spyOn(console, 'error').mockImplementation((s) => lines.push(String(s)));
  });
  afterEach(() => {
    process.env.NODE_ENV = savedEnv;
    vi.restoreAllMocks();
  });

  test('correct order: message then data', () => {
    const log = createLogger('test:x');
    log.info('hello world', { key: 7 });
    expect(lines[0]).toContain('hello world');
    expect(lines[0]).toContain('"key":7');
    expect(lines[0]).not.toContain('[object Object]');
  });

  test('inverted pino-style call must not destroy information', () => {
    const log = createLogger('test:x');
    log.info({ key: 7 }, 'hello world');
    expect(lines[0]).toContain('hello world');
    expect(lines[0]).toContain('"key":7');
    expect(lines[0]).not.toContain('[object Object]');
  });

  test('object-only call renders content', () => {
    const log = createLogger('test:x');
    log.info({ key: 7 });
    expect(lines[0]).toContain('"key":7');
    expect(lines[0]).not.toContain('[object Object]');
  });

  test('Error in data slot preserves message and stack', () => {
    const log = createLogger('test:x');
    log.error('it broke', new Error('boom'));
    expect(lines[0]).toContain('it broke');
    expect(lines[0]).toContain('boom');
    expect(lines[0]).not.toBe('{}');
  });

  test('Error in message slot preserves message', () => {
    const log = createLogger('test:x');
    log.error(new Error('boom'));
    expect(lines[0]).toContain('boom');
    expect(lines[0]).not.toContain('[object Object]');
  });

  test('circular data does not crash or print object-Object', () => {
    const log = createLogger('test:x');
    const c = { a: 1 };
    c.self = c;
    log.info('circular test', c);
    expect(lines[0]).toContain('circular test');
    expect(lines[0]).not.toContain('[object Object]');
  });

  test('bigint data does not crash', () => {
    const log = createLogger('test:x');
    log.info('bigint test', { n: 42n });
    expect(lines[0]).toContain('bigint test');
    expect(lines[0]).toContain('42');
  });
});

describe('variadic payload preservation', () => {
  let savedEnv;
  let lines;
  beforeEach(() => {
    savedEnv = process.env.NODE_ENV;
    delete process.env.NODE_ENV;
    lines = [];
    vi.spyOn(console, 'log').mockImplementation((s) => lines.push(String(s)));
  });
  afterEach(() => {
    process.env.NODE_ENV = savedEnv;
    vi.restoreAllMocks();
  });

  test('3+-arg call drops nothing', () => {
    const log = createLogger('test:x');
    log.info('multi', 'alpha', 'beta', 'gamma');
    expect(lines[0]).toContain('multi');
    expect(lines[0]).toContain('alpha');
    expect(lines[0]).toContain('beta');
    expect(lines[0]).toContain('gamma');
  });
});
