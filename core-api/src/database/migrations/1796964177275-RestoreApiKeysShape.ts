import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Puts `api_keys` back into the shape RebuildApiKeys1797418688076 expects.
 *
 * HashStoredSecretTokens1796964177274 replaced the unique `key` with a unique
 * `keyHash`. RebuildApiKeys comes from upstream, where that never happened: it
 * drops the unique constraint on `key`, which would be missing, and leaves
 * `keyHash` NOT NULL behind, which would refuse every new key. It deletes all
 * old keys itself, so nothing is lost here.
 *
 * Generated with `task migration:generate name=RestoreApiKeysShape` against a
 * database that ends at HashStoredSecretTokens. Changed by hand: the timestamp,
 * so that it runs before RebuildApiKeys, and the guard in `up`. The rest of the
 * generator's output was drift on other tables and is left out.
 */
export class RestoreApiKeysShape1796964177275 implements MigrationInterface {
    name = 'RestoreApiKeysShape1796964177275'

    public async up(queryRunner: QueryRunner): Promise<void> {
        // Already rebuilt: this database ran the upstream migrations first
        if (!(await queryRunner.hasColumn('api_keys', 'keyHash'))) return;

        await queryRunner.query(`ALTER TABLE "api_keys" DROP CONSTRAINT "UQ_df3b25181df0b4b59bd93f16e10"`);
        await queryRunner.query(`ALTER TABLE "api_keys" DROP COLUMN "keyHash"`);
        await queryRunner.query(`ALTER TABLE "api_keys" ADD CONSTRAINT "UQ_e42cf55faeafdcce01a82d24849" UNIQUE ("key")`);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`ALTER TABLE "api_keys" DROP CONSTRAINT "UQ_e42cf55faeafdcce01a82d24849"`);
        await queryRunner.query(`ALTER TABLE "api_keys" ADD "keyHash" character varying(64) NOT NULL`);
        await queryRunner.query(`ALTER TABLE "api_keys" ADD CONSTRAINT "UQ_df3b25181df0b4b59bd93f16e10" UNIQUE ("keyHash")`);
    }

}
