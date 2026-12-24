import {
  JOB_MAX_RETRIES,
  JOB_RUNNING_DEFAULT_TIMEOUT_SECONDS,
  JOB_RUNNING_EXPIRY_BATCH,
  JOB_RUNNING_EXPIRY_REASON,
  JOB_RUNNING_GRACE_SECONDS,
} from '@/common/constants/app.constants';
import { Lock } from '@/services/redis/lock.decorator';
import { Injectable, Logger } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { DataSource } from 'typeorm';
import { ConnectorRegistryService } from '../connectors/connector-registry.service';
import { WorkerStreamRegistry } from '../workers/worker-stream-registry.service';
import { JobErrorLog } from './entities/job-error-log.entity';
import { WorkflowRunnerService } from './workflow-runner.service';

interface ExpiredJob {
  id: string;
  jobHistoryId: string | null;
  workerId: string | null;
}

/**
 * Gives up on claimed jobs that never report back.
 *
 * The stale-worker sweep only releases the jobs of a worker that is gone. A
 * job stuck on a worker that is still online (the claim's answer was lost, the
 * container hung) stayed IN_PROGRESS forever. Its run never finished, and
 * later scheduled runs of the workflow were skipped as already running.
 *
 * Measured from the claim (`pickJobAt`), a job may take its connector's
 * manifest timeout plus {@link JOB_RUNNING_GRACE_SECONDS}. Past that it is
 * failed with its retries spent: the next attempt would hold the run for as
 * long again. The worker is asked to stop it, and the run is advanced.
 *
 * Runs every 10 minutes behind a Redis lock, so one replica sweeps.
 */
@Injectable()
export class JobRunningExpiryService {
  private readonly logger = new Logger(JobRunningExpiryService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly connectorRegistry: ConnectorRegistryService,
    private readonly workerStreamRegistry: WorkerStreamRegistry,
    private readonly workflowRunnerService: WorkflowRunnerService,
  ) {}

  @Cron('*/10 * * * *')
  @Lock('cron:jobs-running-expiry', { ttl: 10 * 60 * 1000 })
  async expireRunningJobs(): Promise<void> {
    let expired = 0;

    for (;;) {
      const rows = await this.expireBatch();
      expired += rows.length;
      await this.stopOnWorkers(rows);
      await this.advanceRuns(rows);
      if (rows.length < JOB_RUNNING_EXPIRY_BATCH) break;
    }

    if (expired > 0) {
      this.logger.warn(
        `Running expiry: failed ${expired} job(s) whose worker did not report a result before the deadline`,
      );
    }
  }

  /** Fails one batch and logs the reason on each job, in one transaction. */
  private expireBatch(): Promise<ExpiredJob[]> {
    const slugs = this.connectorRegistry.getAllConnectors().map((c) => c.slug);
    const timeouts = slugs.map(
      (slug) => this.connectorRegistry.getResourceDefaults(slug).timeoutSeconds,
    );

    return this.dataSource.transaction(async (manager) => {
      // `pickJobAt` has no time zone and is written from a Date, so it is
      // compared to a Date sent the same way, never to now(). TypeORM answers
      // an UPDATE with `[rows, rowCount]`, not the rows.
      const [rows]: [ExpiredJob[], number] = await manager.query(
        `WITH expired AS (
           SELECT j.id
             FROM jobs j
             LEFT JOIN tools t ON t.id = j."toolId"
             LEFT JOIN unnest($1::text[], $2::int[]) AS c(slug, timeout) ON c.slug = t.name
            WHERE j.status = 'in_progress'
              AND j."pickJobAt" + make_interval(secs => COALESCE(c.timeout, $3::int) + $4::int) < $5::timestamp
            LIMIT $6
            FOR UPDATE OF j SKIP LOCKED
         )
         UPDATE jobs
            SET status = 'failed', "retryCount" = $7, "updatedAt" = now()
           FROM expired
          WHERE jobs.id = expired.id
            AND jobs.status = 'in_progress'
         RETURNING jobs.id, jobs."jobHistoryId", jobs."workerId"`,
        [
          slugs,
          timeouts,
          JOB_RUNNING_DEFAULT_TIMEOUT_SECONDS,
          JOB_RUNNING_GRACE_SECONDS,
          new Date(),
          JOB_RUNNING_EXPIRY_BATCH,
          JOB_MAX_RETRIES,
        ],
      );

      if (rows.length > 0) {
        await manager.insert(
          JobErrorLog,
          rows.map((row) => ({
            jobId: row.id,
            logMessage: JOB_RUNNING_EXPIRY_REASON,
            payload: '{}',
          })),
        );
      }
      return rows;
    });
  }

  /** Best-effort: the job is already failed, and a late result is discarded. */
  private async stopOnWorkers(rows: ExpiredJob[]): Promise<void> {
    for (const { id, workerId } of rows) {
      if (!workerId) continue;
      try {
        await this.workerStreamRegistry.publishCancel({
          workerId,
          jobId: id,
          reason: 'job deadline exceeded',
        });
      } catch (error) {
        this.logger.warn(
          `Failed to publish cancel for expired job ${id}: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    }
  }

  /** Lets the engine close every run the batch touched. One failure never stops the rest. */
  private async advanceRuns(rows: ExpiredJob[]): Promise<void> {
    const runIds = new Set(
      rows.flatMap((row) => (row.jobHistoryId ? [row.jobHistoryId] : [])),
    );
    for (const runId of runIds) {
      try {
        await this.workflowRunnerService.advanceRun(runId);
      } catch (error) {
        this.logger.warn(
          `Failed to advance run ${runId} after expiring its running jobs: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    }
  }
}
