import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Publish-readiness of this package's manifest, and the guard that nothing publishes it yet (see plans/private-card-format/publishing-card-verifier-and-press-core.md).
const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = join(here, '..');
const repo = join(pkgDir, '..');
const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));

describe('publish manifest', () => {
  it('is a public, built, dist-only package', () => {
    expect(pkg.private).toBeUndefined();
    expect(pkg.publishConfig).toEqual({ access: 'public' });
    expect(pkg.files).toEqual(['dist', 'README.md']);
    expect(pkg.version).toBe('0.0.1');
    expect(pkg.repository.directory).toBe(pkgDir.split('/').pop());
    expect(pkg.scripts.build).toContain('tsconfig.build.json');
    for (const target of [pkg.main, pkg.types, pkg.exports['.'].default, pkg.exports['.'].types]) expect(target.startsWith('./dist/')).toBe(true);
  });
  it('declares the runtime dependencies its dist imports', () => {
    expect(Object.keys(pkg.dependencies).sort()).toEqual(['@noble/ciphers', '@noble/curves', '@noble/hashes', '@noble/post-quantum', '@scure/base']);
    for (const v of Object.values(pkg.dependencies) as string[]) expect(v).toMatch(/^\d+\.\d+\.\d+$/);
  });
  it('is not wired into any publish script or workflow', () => {
    const files = [join(repo, 'scripts/publish-npm-package.sh'), join(repo, 'scripts/deploy-all.sh')];
    const wf = join(repo, '.github/workflows');
    if (existsSync(wf)) for (const f of readdirSync(wf)) files.push(join(wf, f));
    for (const f of files.filter(existsSync)) {
      const text = readFileSync(f, 'utf8');
      expect(text.includes('@membership-card-protocol/press-core'), f).toBe(false);
      expect(text.includes('@membership-card-protocol/card-verifier'), f).toBe(false);
      expect(/publish\.sh[^\n]*(press-core|card-verifier)|(press-core|card-verifier)[^\n]*publish/.test(text), f).toBe(false);
    }
  });
});
