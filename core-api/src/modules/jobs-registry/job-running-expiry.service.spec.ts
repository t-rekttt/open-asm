import {
  JOB_MAX_RETRIES,
  JOB_RUNNING_DEFAULT_TIMEOUT_SECONDS,
  JOB_RUNNING_EXPIRY_BATCH,
  JOB_RUNNING_EXPIRY_REASON,
  JOB_RUNNING_GRACE_SECONDS,
} from '@/common/constants/app.constants';
import { RedisLockService } from '@/services/redis/distributed-lock.service';
import { Test } from '@nestjs/testing';
import { DataSource } from 'typeorm';
import { ConnectorRegistryService } from '../connectors/connector-registry.service';
import { WorkerStreamRegistry } from '../workers/worker-stream-registry.service';
import { JobErrorLog } from './entities/job-error-log.entity';
import { JobRunningExpiryService } from './job-running-expiry.service';
import { WorkflowRunnerService } from './workflow-runner.service';

/** What TypeORM's Postgres driver returns for an UPDATE: `[rows, rowCount]`. */
function expiredRows(count: number, runs = 1) {
  const rows = Array.from({ length: count }, (_, i) => ({
    id: `job-${i}`,
    jobHistoryId: `run-${i % runs}`,
    workerId: 'worker-1',
  }));
  return [rows, rows.length];
}

describe('JobRunningExpiryService', () => {
  let service: JobRunningExpiryService;

  const manager = { query: jest.fn(), insert: jest.fn() };
  const dataSource = {
    transaction: jest.fn((work: (m: typeof manager) => Promise<unknown>) =>
      work(manager),
    ),
  };
  const connectorRegistry = {
    getAllConnectors: jest.fn(() => [{ slug: 'nuclei' }, { slug: 'naabu' }]),
    getResourceDefaults: jest.fn((slug: string) => ({
      timeoutSeconds: slug === 'nuclei' ? 7200 : 600,
    })),
  };
  const streams = { publishCancel: jest.fn() };
  const workflowRunner = { advanceRun: jest.fn() };
  const redisLock = { withLock: jest.fn() };

  beforeEach(async () => {
    jest.clearAllMocks();
    manager.query.mockResolvedValue([[], 0]);
    streams.publishCancel.mockResolvedValue(undefined);
    workflowRunner.advanceRun.mockResolvedValue(undefined);
    redisLock.withLock.mockImplementation(
      (_key: string, _ttl: number, action: () => Promise<unknown>) => action(),
    );
    jest
      .spyOn(RedisLockService, 'current', 'get')
      .mockReturnValue(redisLock as unknown as RedisLockService);

    const module = await Test.createTestingModule({
      providers: [
        JobRunningExpiryService,
        { provide: DataSource, useValue: dataSource },
        { provide: ConnectorRegistryService, useValue: connectorRegistry },
        { provide: WorkerStreamRegistry, useValue: streams },
        { provide: WorkflowRunnerService, useValue: workflowRunner },
      ],
    }).compile();
    service = module.get(JobRunningExpiryService);
  });

  it('gives each tool its own manifest timeout plus the grace', async () => {
    await service.expireRunningJobs();

    const [, params] = manager.query.mock.calls[0] as [string, unknown[]];
    expect(params).toEqual([
      ['nuclei', 'naabu'],
      [7200, 600],
      JOB_RUNNING_DEFAULT_TIMEOUT_SECONDS,
      JOB_RUNNING_GRACE_SECONDS,
      expect.any(Date),
      JOB_RUNNING_EXPIRY_BATCH,
      JOB_MAX_RETRIES,
    ]);
  });

  it('logs why, stops the worker and advances each run once', async () => {
    manager.query.mockResolvedValueOnce(expiredRows(3, 2));

    await service.expireRunningJobs();

    expect(manager.insert).toHaveBeenCalledWith(
      JobErrorLog,
      ['job-0', 'job-1', 'job-2'].map((jobId) => ({
        jobId,
        logMessage: JOB_RUNNING_EXPIRY_REASON,
        payload: '{}',
      })),
    );
    expect(streams.publishCancel).toHaveBeenCalledTimes(3);
    expect(workflowRunner.advanceRun.mock.calls).toEqual([['run-0'], ['run-1']]);
  });

  it('advances the runs even when a worker cannot be told or a run fails', async () => {
    manager.query.mockResolvedValueOnce(expiredRows(2, 2));
    streams.publishCancel.mockRejectedValue(new Error('redis down'));
    workflowRunner.advanceRun.mockRejectedValueOnce(new Error('deadlock'));

    await service.expireRunningJobs();

    expect(workflowRunner.advanceRun).toHaveBeenLastCalledWith('run-1');
  });

  it('drains a backlog batch by batch', async () => {
    manager.query.mockResolvedValueOnce(expiredRows(JOB_RUNNING_EXPIRY_BATCH));

    await service.expireRunningJobs();

    expect(manager.query).toHaveBeenCalledTimes(2);
  });

  it('writes nothing when no job is past its deadline', async () => {
    await service.expireRunningJobs();

    expect(manager.insert).not.toHaveBeenCalled();
    expect(workflowRunner.advanceRun).not.toHaveBeenCalled();
  });
});
