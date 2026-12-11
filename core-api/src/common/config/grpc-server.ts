import { ServerCredentials } from '@grpc/grpc-js';
import { readFileSync } from 'fs';
import { isLocalEnv } from './runtime-env';

/**
 * gRPC server reflection lists every service and message to anyone who can
 * reach the port. On by default for local development only; anywhere else
 * GRPC_REFLECTION=true turns it on.
 */
export const grpcReflectionEnabled = (
  env: NodeJS.ProcessEnv = process.env,
): boolean =>
  env.GRPC_REFLECTION === undefined || env.GRPC_REFLECTION === ''
    ? isLocalEnv(env)
    : env.GRPC_REFLECTION === 'true';

/**
 * TLS for the worker gRPC port, from GRPC_TLS_CERT_FILE and GRPC_TLS_KEY_FILE
 * (PEM). With GRPC_TLS_CA_FILE as well, workers must present a client
 * certificate signed by that CA. Unset, the port stays plaintext (for a TLS
 * terminating proxy in front, or a private network).
 */
export function grpcServerCredentials(
  env: NodeJS.ProcessEnv = process.env,
  read: (file: string) => Buffer = (file) => readFileSync(file),
): ServerCredentials | undefined {
  const certFile = env.GRPC_TLS_CERT_FILE || undefined;
  const keyFile = env.GRPC_TLS_KEY_FILE || undefined;
  const caFile = env.GRPC_TLS_CA_FILE || undefined;

  if (!certFile && !keyFile) {
    if (caFile) {
      throw new Error(
        'GRPC_TLS_CA_FILE needs GRPC_TLS_CERT_FILE and GRPC_TLS_KEY_FILE',
      );
    }
    return undefined;
  }
  if (!certFile || !keyFile) {
    throw new Error(
      'GRPC_TLS_CERT_FILE and GRPC_TLS_KEY_FILE must be set together',
    );
  }

  return ServerCredentials.createSsl(
    caFile ? read(caFile) : null,
    [{ cert_chain: read(certFile), private_key: read(keyFile) }],
    Boolean(caFile),
  );
}
