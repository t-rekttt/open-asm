import * as fs from 'fs';
import * as path from 'path';

/**
 * Workers pull exactly the image the manifest names. A tag can be re-pushed on
 * the registry, so every connector image must carry the digest it was synced
 * at (scripts/sync-tool-manifest.mjs pins them).
 */
describe('connector manifest', () => {
  const manifest = JSON.parse(
    fs.readFileSync(
      path.resolve(__dirname, '../../../resources/connectors/manifest.json'),
      'utf-8',
    ),
  ) as { connectors: { slug: string; image?: string }[] };

  it('pins every connector image to a digest', () => {
    const unpinned = manifest.connectors
      .filter((c) => c.image && !/:[^/@]+@sha256:[0-9a-f]{64}$/.test(c.image))
      .map((c) => `${c.slug}: ${c.image}`);
    expect(unpinned).toEqual([]);
  });
});
