import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Stops the database from holding working credentials:
 *
 * - `workers.token` keeps only the SHA-256 of each worker token. Workers
 *   still send the token itself, and the app hashes it before the lookup, so
 *   connected workers carry on as they are.
 * - `api_keys` gains `keyHash` (SHA-256 of the key) for lookups; `key` stops
 *   being unique, and the app encrypts each plain key the next time it reads
 *   it (ApiKeysService.getCurrentApiKey). SQL cannot, the KEK lives in the app.
 * - Audit events written by an API-key caller named the actor with the first
 *   64 characters of the key, that is the whole 36-character key. Those names
 *   are replaced with a generic label where the database role may edit the
 *   append-only audit table (superuser or audit_maintenance); elsewhere the
 *   step is skipped with a notice so the migration still applies.
 */
export class HashStoredSecretTokens1796900000000 implements MigrationInterface {
  name = 'HashStoredSecretTokens1796900000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `UPDATE "workers" SET "token" = encode(sha256(convert_to("token", 'UTF8')), 'hex') WHERE "token" IS NOT NULL AND "token" !~ '^[0-9a-f]{64}$'`,
    );

    await queryRunner.query(
      `ALTER TABLE "api_keys" ADD "keyHash" character varying(64)`,
    );
    await queryRunner.query(
      `UPDATE "api_keys" SET "keyHash" = encode(sha256(convert_to("key", 'UTF8')), 'hex')`,
    );
    await queryRunner.query(
      `ALTER TABLE "api_keys" ALTER COLUMN "keyHash" SET NOT NULL`,
    );
    await queryRunner.query(
      `ALTER TABLE "api_keys" ADD CONSTRAINT "UQ_df3b25181df0b4b59bd93f16e10" UNIQUE ("keyHash")`,
    );
    await queryRunner.query(
      `ALTER TABLE "api_keys" DROP CONSTRAINT IF EXISTS "UQ_e42cf55faeafdcce01a82d24849"`,
    );

    await queryRunner.query(`
      DO $$
      BEGIN
        PERFORM set_config('app.audit_pii_sweep', 'on', true);
        UPDATE "audit_events" SET "actorName" = 'API key'
          WHERE "actorType" = 'api_key' AND "actorName" IS DISTINCT FROM 'API key';
        PERFORM set_config('app.audit_pii_sweep', 'off', true);
      EXCEPTION WHEN others THEN
        RAISE NOTICE 'API keys left in audit_events actor names: %', SQLERRM;
      END
      $$
    `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    // Hashed worker tokens cannot be restored: after a rollback each worker
    // joins again with a new join key. Encrypted API keys stay encrypted;
    // rotate the workspace key to get a plain one.
    await queryRunner.query(
      `ALTER TABLE "api_keys" ADD CONSTRAINT "UQ_e42cf55faeafdcce01a82d24849" UNIQUE ("key")`,
    );
    await queryRunner.query(
      `ALTER TABLE "api_keys" DROP CONSTRAINT "UQ_df3b25181df0b4b59bd93f16e10"`,
    );
    await queryRunner.query(`ALTER TABLE "api_keys" DROP COLUMN "keyHash"`);
  }
}
