import { ReflectionService } from '@grpc/reflection';
import { Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { MicroserviceOptions } from '@nestjs/microservices';
import { Transport } from '@nestjs/microservices';
import type { NestNodeApplication } from '@nestjs/platform-node';
import 'dotenv/config';
import * as fs from 'fs';
import * as path from 'path';
import { join } from 'path';
import 'reflect-metadata';
import { AppModule } from './app.module';
import { configureApp, createHttpAdapter } from './bootstrap/configure-app';
import { setupApiDocs } from './bootstrap/setup-api-docs';
import { isLocalEnv } from './common/config/runtime-env';
import {
  DEFAULT_GRPC_PORT,
  DEFAULT_PORT,
  GRPC_KEEPALIVE,
} from './common/constants/app.constants';
import {
  assertDeploymentSecrets,
  deploymentSecretWarnings,
} from './common/config/deployment-secrets';
import {
  grpcReflectionEnabled,
  grpcServerCredentials,
} from './common/config/grpc-server';
import { assertEncryptionKeys } from './common/utils/encryption.util';
import { registerGracefulShutdown } from './modules/agents/run-control/graceful-shutdown';
import { RunControl } from './modules/agents/run-control/run-control';
async function bootstrap() {
  // Before anything reads or writes a stored credential
  assertEncryptionKeys();
  assertDeploymentSecrets();
  for (const warning of deploymentSecretWarnings()) {
    new Logger('Security').warn(warning);
  }
  const app = await NestFactory.create<NestNodeApplication>(
    AppModule,
    createHttpAdapter(),
    {
      bodyParser: false,
      logger: ['log', 'error', 'warn', 'verbose'],
    },
  );
  configureApp(app);
  // SIGTERM/SIGINT: let the agent runs finish (or save as interrupted) before
  // the app closes, so a deploy does not drop them. Replaces
  // `app.enableShutdownHooks()`, which would close the app at once.
  registerGracefulShutdown(app, app.get(RunControl, { strict: false }));

  // Full API reference at http://localhost:6276/api/docs (not served when
  // deployed); the API-key reference at /api/platform/docs, always. The codegen
  // file below is written from the full document.
  const document = setupApiDocs(app, { production: !isLocalEnv() });

  const pathOutputOpenApi = '../.open-api/open-api.json';

  // For the console's API codegen in a checkout. The image runs as a user
  // that cannot write there, and the API does not need the file to serve.
  try {
    fs.mkdirSync(path.dirname(pathOutputOpenApi), { recursive: true });
    fs.writeFileSync(pathOutputOpenApi, JSON.stringify(document));
  } catch (error) {
    new Logger('Application').warn(
      `Skipped writing ${pathOutputOpenApi}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const grpcPort = process.env.GRPC_PORT ?? DEFAULT_GRPC_PORT;
  app.connectMicroservice<MicroserviceOptions>({
    transport: Transport.GRPC,
    options: {
      package: ['workers', 'jobs_registry'],
      protoPath: [
        join(__dirname, 'proto/workers.proto'),
        join(__dirname, 'proto/jobs_registry.proto'),
      ],
      url: `0.0.0.0:${grpcPort}`,
      loader: {
        includeDirs: [join(__dirname, 'proto')],
        keepCase: false,
        longs: String,
        enums: String,
        defaults: true,
        oneofs: true,
      },
      credentials: grpcServerCredentials(),
      onLoadPackageDefinition: (pkg, server) => {
        if (!grpcReflectionEnabled()) return;
        const reflection = new ReflectionService(pkg);
        reflection.addToServer(server);
      },
      maxReceiveMessageLength: 64 * 1024 * 1024,
      maxSendMessageLength: 64 * 1024 * 1024,
      keepalive: GRPC_KEEPALIVE,
    },
  });

  const logger = new Logger('Application');

  // Start server
  await app.startAllMicroservices();

  const port = process.env.PORT ?? DEFAULT_PORT;
  await app.listen(port);
  logger.log(`gRPC server is running on port ${grpcPort}`);
  logger.log(`Application is running on port ${port}`);
}

void bootstrap();
