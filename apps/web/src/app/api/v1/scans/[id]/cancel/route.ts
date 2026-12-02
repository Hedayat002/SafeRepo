import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { connectDB } from '@/lib/db';
import { Scan } from '@/models/scan';
import { scanIdParamSchema } from '@/lib/schemas';
import {
  formatErrorResponse,
  ValidationError,
  NotFoundError,
  ConflictError,
} from '@/lib/errors';
import { requireAllowedOrigin } from '@/lib/request-security';

/**
 * POST /api/v1/scans/:id/cancel
 *
 * Cancels a queued or in-progress scan.
 * - Requires authentication.
 * - Validates scanId parameter format.
 * - Enforces user authorization (returns 404 if not found or belongs to another user).
 * - Rejects cancellation of terminal scans with 409 Conflict.
 * - For 'queued' scans: immediately transitions to 'failed' with error "Cancelled by user".
 * - For in-progress scans ('cloning', 'scanning', 'normalizing'): sets cancelRequested: true
 *   so the executing worker aborts gracefully upon next heartbeat check.
 * - Returns 200 OK with the updated scan data.
 */
export async function POST(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
): Promise<NextResponse> {
  try {
    requireAllowedOrigin(request.headers);
    const { user } = await requireAuth();
    const params = await context.params;

    const parseResult = scanIdParamSchema.safeParse(params);
    if (!parseResult.success) {
      throw new ValidationError('Invalid scan ID parameter', parseResult.error.issues);
    }

    const { id } = parseResult.data;

    await connectDB();

    const ownedScan = { _id: id, userId: user._id };
    // These transitions are conditional on the persisted state. A worker may
    // claim a queued scan or finish an active scan while cancellation arrives.
    const updatedScan = await Scan.findOneAndUpdate(
      { ...ownedScan, status: 'queued' },
      {
        $set: {
          status: 'failed',
          error: 'Cancelled by user',
          completedAt: new Date(),
        },
      },
      { returnDocument: 'after' }
    ) ?? await Scan.findOneAndUpdate(
      { ...ownedScan, status: { $in: ['cloning', 'scanning', 'normalizing'] } },
      { $set: { cancelRequested: true } },
      { returnDocument: 'after' }
    );

    if (!updatedScan) {
      const scan = await Scan.findOne(ownedScan).select('status').lean();
      if (!scan) {
        throw new NotFoundError(`Scan ${id} not found`);
      }
      throw new ConflictError(
        `Cannot cancel scan ${id} because it has already reached a terminal state (${scan.status})`
      );
    }

    return NextResponse.json({
      data: {
        id: updatedScan._id.toString(),
        repositoryOwner: updatedScan.repositoryOwner,
        repositoryName: updatedScan.repositoryName,
        repositoryUrl: updatedScan.repositoryUrl,
        branch: updatedScan.branch,
        commitSha: updatedScan.commitSha,
        status: updatedScan.status,
        cancelRequested: updatedScan.cancelRequested,
        scanners: updatedScan.scanners,
        summary: updatedScan.summary,
        error: updatedScan.error,
        startedAt: updatedScan.startedAt,
        completedAt: updatedScan.completedAt,
        duration: updatedScan.duration,
        createdAt: updatedScan.createdAt,
        updatedAt: updatedScan.updatedAt,
      },
    });
  } catch (err) {
    const { body, status } = formatErrorResponse(err);
    return NextResponse.json(body, { status });
  }
}
