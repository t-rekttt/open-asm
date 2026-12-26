import { plainToInstance } from 'class-transformer';
import { validateSync } from 'class-validator';
import {
  CreateReportScheduleDto,
  PreviewSummaryQueryDto,
  PreviewVulQueryDto,
  ReportDownloadQueryDto,
} from './reports.dto';

const cronErrors = (cron: string) =>
  validateSync(plainToInstance(CreateReportScheduleDto, { type: 'SUMMARY', cron })).filter(
    (e) => e.property === 'cron',
  );

describe('CreateReportScheduleDto.cron', () => {
  it.each(['0 8 * * 1', '30 * * * *', '5 0 1 * *'])('accepts %s (a fixed minute)', (cron) => {
    expect(cronErrors(cron)).toHaveLength(0);
  });

  it.each(['* * * * *', '*/5 * * * *', '0,30 * * * *', '0-10 * * * *', 'disabled'])(
    'refuses %s',
    (cron) => {
      expect(cronErrors(cron)).not.toHaveLength(0);
    },
  );
});

describe('ReportDownloadQueryDto.disposition', () => {
  const errors = (query: object) => validateSync(plainToInstance(ReportDownloadQueryDto, query));

  it.each([{}, { disposition: 'attachment' }, { disposition: 'inline' }])('accepts %j', (query) => {
    expect(errors(query)).toHaveLength(0);
  });

  it('refuses any other disposition', () => {
    expect(errors({ disposition: 'form-data' })).not.toHaveLength(0);
  });
});

describe('report preview filters', () => {
  // `?targetIds=a` reaches the DTO as a string, `?targetIds=a&targetIds=b` as an array.
  it.each([
    [PreviewSummaryQueryDto, { targetIds: 'a' }, { targetIds: ['a'] }],
    [PreviewSummaryQueryDto, { targetIds: ['a', 'b'] }, { targetIds: ['a', 'b'] }],
    [PreviewVulQueryDto, { targetIds: 'a', vulnIds: 'v' }, { targetIds: ['a'], vulnIds: ['v'] }],
  ])('%p reads %j as a list', (dto, query, expected) => {
    const parsed = plainToInstance<object, object>(dto, query);
    expect(validateSync(parsed)).toHaveLength(0);
    expect(parsed).toMatchObject(expected);
  });

  it('leaves an absent filter absent', () => {
    const parsed = plainToInstance(PreviewVulQueryDto, {});
    expect(validateSync(parsed)).toHaveLength(0);
    expect(parsed.targetIds).toBeUndefined();
  });

  it('still refuses a filter that is not text', () => {
    expect(validateSync(plainToInstance(PreviewSummaryQueryDto, { targetIds: { a: 1 } }))).not.toHaveLength(0);
  });
});
