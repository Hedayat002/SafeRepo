import { SEVERITY_LEVELS } from '@/lib/dashboard-utils';
import { Finding, type IFinding } from '@/models/finding';
import type { Types } from 'mongoose';
import type { FindingCategory, FindingScanner, FindingSeverity } from '@/types';

interface FindingFilter {
  scanId: Types.ObjectId;
  userId: Types.ObjectId;
  severity?: FindingSeverity;
  category?: FindingCategory;
  scanner?: FindingScanner;
}

export async function readFindingsPage(filter: FindingFilter, page: number, perPage: number) {
  const [findings, total] = await Promise.all([
    Finding.aggregate<IFinding & { _id: Types.ObjectId }>([
      { $match: filter },
      { $addFields: { severityRank: { $indexOfArray: [[...SEVERITY_LEVELS].reverse(), '$severity'] } } },
      { $sort: { severityRank: -1, file: 1, line: 1, _id: 1 } },
      { $skip: (page - 1) * perPage },
      { $limit: perPage },
      { $unset: 'severityRank' },
    ]),
    Finding.countDocuments(filter),
  ]);
  return { findings, total };
}
