import { isLocalEnv } from './runtime-env';

const MIN_SECRET_LENGTH = 32;

/** Shipped in docker-compose.yml or example.env; public, so never a secret */
const KNOWN_WEAK_WORKER_KEYS = new Set(['change_me', 'changeme', 'password']);
const DEFAULT_RUSTFS_ACCESS_KEY = 'rustfsadmin';
const DEFAULT_RUSTFS_SECRET_KEY = 'rustfssecret';

/**
 * Deployed (NODE_ENV neither development nor test), refuses to boot on the
 * credentials the repository ships, as `assertEncryptionKeys` and
 * `resolveAuthSecret` do for theirs:
 *
 * - OASM_CLOUD_APIKEY admits a worker that claims the jobs of every
 *   workspace. Empty disables it; otherwise it must be random and long.
 * - RUSTFS_ACCESS_KEY / RUSTFS_SECRET_KEY sign object-storage requests. With
 *   the public defaults anyone who reaches the storage endpoint (the console
 *   proxies it) can read and write every bucket. Not checked when
 *   S3_USE_DEFAULT_CREDENTIALS=true (IAM role / instance profile).
 */
export function assertDeploymentSecrets(
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (isLocalEnv(env)) return;
  const problems: string[] = [];

  const cloudKey = env.OASM_CLOUD_APIKEY?.trim() ?? '';
  if (
    cloudKey !== '' &&
    (cloudKey.length < MIN_SECRET_LENGTH ||
      KNOWN_WEAK_WORKER_KEYS.has(cloudKey.toLowerCase()))
  ) {
    problems.push(
      `OASM_CLOUD_APIKEY must be empty (no global workers) or a random value of at least ${MIN_SECRET_LENGTH} characters (e.g. \`openssl rand -base64 32\`): it lets a worker join and run every workspace's jobs. Give WORKER_API_KEY of the built-in worker the same value.`,
    );
  }

  if (env.S3_USE_DEFAULT_CREDENTIALS?.trim().toLowerCase() !== 'true') {
    const accessKey = env.RUSTFS_ACCESS_KEY?.trim() ?? '';
    const secretKey = env.RUSTFS_SECRET_KEY?.trim() ?? '';
    if (
      !accessKey ||
      !secretKey ||
      accessKey === DEFAULT_RUSTFS_ACCESS_KEY ||
      secretKey === DEFAULT_RUSTFS_SECRET_KEY
    ) {
      problems.push(
        `RUSTFS_ACCESS_KEY and RUSTFS_SECRET_KEY must both be set and not the shipped defaults (${DEFAULT_RUSTFS_ACCESS_KEY}/${DEFAULT_RUSTFS_SECRET_KEY}): anyone who reaches object storage could sign requests with them. Set the same pair on the storage server, or S3_USE_DEFAULT_CREDENTIALS=true for an IAM role.`,
      );
    }
  }

  if (problems.length > 0) {
    throw new Error(
      `Refusing to start with insecure credentials:\n${problems
        .map((problem) => `  - ${problem}`)
        .join('\n')}`,
    );
  }
}
