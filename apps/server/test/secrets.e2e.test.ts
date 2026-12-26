import 'reflect-metadata';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import Database from 'better-sqlite3';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/bootstrap.js';
import { loadConfig } from '../src/config.js';
import { FindingsStore } from '../src/scans/findings-store.js';
import type { NormalizedFinding, ScanResults } from '../src/scans/results.js';

const HOUR = 3600_000;

const secret = (name: string, file = 'config/app.env'): NormalizedFinding => ({
  fingerprint: `secret:generic-api-key:${name}`, issueKey: `single:secret:generic-api-key:${name}`, kind: 'secret', tool: 'gitleaks', ruleId: 'generic-api-key', title: name, severity: 'high', file, line: 1, vulnerabilityId: null, details: { locations: [{ file, line: 1 }] },
});

describe('leaked secrets', () => {
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let db: Database.Database;
  let id = 0;
  let clock = 0;

  /** One scan of the default branch, each an hour after the one before. */
  const scan = (found: NormalizedFinding[], extra: Partial<ScanResults> = {}) =>
    app.get(FindingsStore).apply(id, { completed: ['gitleaks'], failed: [], findings: found, ...extra }, new Date(Date.now() + ++clock * HOUR), null);
  const list = async (status: string) => (await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues.flatMap((i: { findings: unknown[] }) => i.findings) as Array<{ title: string; goneAt: string | null; reopenedAt: string | null; markedFixedAt: string | null; ignoredReason: string | null; tool: string; details: Record<string, unknown> }>;
  const titles = async (status: string) => (await list(status)).map((f) => f.title).sort();
  const decide = (action: string, name: string, extra = {}) => agent.post('/api/issues').send({ action, issues: [{ assetId: id, key: secret(name).issueKey }], ...extra }).expect(200, { changed: 1 });

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), 'spar-secrets-'));
    app = await createApp(
      {
        ...loadConfig({ SPAR_URL: 'https://spar.example.com', SPAR_SECRET_KEY: 'x'.repeat(64), SPAR_SETUP_TOKEN: 'setup-token-for-tests', DATABASE_PATH: join(dir, 'spar.db'), SPAR_WEB_DIST: '/nonexistent', SPAR_VULNERABILITY_INTEL: 'off', SPAR_DOMAIN_CHECK_HOURS: '0' }),
        secureCookies: false,
        pollIntervalMs: 0,
      },
      ['error'],
    );
    await app.init();
    agent = request.agent(app.getHttpServer());
    await agent.post('/api/setup').send({ token: 'setup-token-for-tests', email: 'admin@acme.dev', password: 'long enough password' }).expect(201);
    db = new Database(join(dir, 'spar.db'));
  });
  afterAll(async () => {
    db?.close();
    await app?.close();
  });
  beforeEach(() => {
    db.prepare('delete from assets').run();
    id = Number(db.prepare("insert into assets (type, name) values ('repository', 'acme/keys')").run().lastInsertRowid);
  });

  describe('removed from the code', () => {
    it('stay open, and say since when they are gone', async () => {
      scan([secret('a')]);
      expect((await list('open'))[0].goneAt).toBeNull();
      scan([]);
      const [gone] = await list('open');
      expect(gone).toMatchObject({ title: 'a', goneAt: expect.any(String) });
      scan([]);
      expect((await list('open'))[0].goneAt).toBe(gone.goneAt); // since the first scan that missed it
      expect(await list('fixed')).toEqual([]);
      expect((await agent.get('/api/overview').expect(200)).body).toMatchObject({ open: 1, week: { fixed: 0 } });
    });

    it('are not gone when gitleaks did not complete', async () => {
      scan([secret('a')]);
      scan([], { completed: ['trivy'], failed: ['gitleaks'] });
      expect((await list('open'))[0].goneAt).toBeNull();
    });

    it('are no longer gone once they are back in the code', async () => {
      scan([secret('a')]);
      scan([]);
      scan([secret('a')]);
      expect((await list('open'))[0]).toMatchObject({ goneAt: null, reopenedAt: null });
    });

    it('close when a person says so, and open again only if they are back in the code', async () => {
      scan([secret('a')]);
      scan([]);
      await decide('fixed', 'a', { note: 'Rotated' });
      scan([]);
      expect(await list('open')).toEqual([]);
      expect((await list('fixed'))[0]).toMatchObject({ title: 'a', markedFixedAt: null });
      scan([secret('a')]);
      expect((await list('open'))[0]).toMatchObject({ title: 'a', goneAt: null, reopenedAt: expect.any(String) });
    });

    it('are still gone after taking back that decision', async () => {
      scan([secret('a')]);
      scan([]);
      const { goneAt } = (await list('open'))[0];
      await decide('fixed', 'a');
      await decide('reopen', 'a');
      expect((await list('open'))[0].goneAt).toBe(goneAt);
    });

    it('stay ignored, and are known to be gone when the ignoring ends', async () => {
      scan([secret('a')]);
      await decide('ignore', 'a', { reason: 'A test account' });
      scan([]);
      expect((await list('ignored'))[0]).toMatchObject({ ignoredReason: 'A test account', goneAt: expect.any(String) });
      await decide('reopen', 'a');
      expect((await list('open'))[0].goneAt).toEqual(expect.any(String));
    });

    it('stay fixed when an earlier version of spar closed them by itself', async () => {
      scan([secret('a')]);
      db.prepare("update findings set status = 'fixed', fixed_at = 1").run();
      scan([]);
      expect((await list('fixed'))[0]).toMatchObject({ title: 'a', goneAt: null });
    });
  });
});
