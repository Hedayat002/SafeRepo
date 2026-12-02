// Invoked only in the disposable MongoDB container with synthetic credentials.
const fixtureUser = 'staging-app';
if (process.env.SAFEREPO_MONGO_APP_USER !== fixtureUser ||
    process.env.SAFEREPO_MONGO_APP_PASSWORD !== 'staging-app-password') {
  throw new Error('The queue fixture requires the disposable application account');
}

const connection = new Mongo('mongodb://staging-app:staging-app-password@mongo:27017/saferepo?authSource=saferepo');
const database = connection.getDB('saferepo');
const scanId = ObjectId('000000000000000000000010');
const staleId = ObjectId('000000000000000000000011');
const cancelledId = ObjectId('000000000000000000000012');
const userId = ObjectId('000000000000000000000013');
const terminal = ['completed', 'failed', 'timed_out'];

function verify(condition, error) {
  if (!condition) throw new Error(error);
}

function waitFor(id, predicate, seconds) {
  const endTime = Date.now() + seconds * 1000;
  while (Date.now() < endTime) {
    const scan = database.scans.findOne({ _id: id });
    if (scan && predicate(scan)) return scan;
    sleep(1000);
  }
  throw new Error('Expected disposable scan transition did not occur');
}

function fixture(id, extra) {
  const now = new Date();
  return {
    _id: id,
    userId,
    repositoryOwner: 'Hedayat002',
    repositoryName: 'SafeRepo',
    repositoryUrl: 'https://github.com/Hedayat002/SafeRepo',
    branch: 'main',
    status: 'queued',
    createdAt: now,
    updatedAt: now,
    ...extra,
  };
}

const action = process.env.SAFEREPO_FIXTURE_ACTION;
if (action === 'seed') {
  const identity = database.runCommand({ connectionStatus: 1 }).authInfo;
  verify(identity.authenticatedUsers.length === 1 &&
    identity.authenticatedUsers[0].user === fixtureUser &&
    identity.authenticatedUserRoles.length === 1 &&
    identity.authenticatedUserRoles[0].role === 'readWrite' &&
    identity.authenticatedUserRoles[0].db === 'saferepo', 'Unexpected MongoDB fixture role');

  database.scans.insertMany([
    fixture(scanId, {}),
    fixture(staleId, {
      status: 'scanning',
      workerId: 'fixture-abandoned-worker',
      heartbeatAt: new Date(Date.now() - 600000),
    }),
    fixture(cancelledId, { status: 'failed', error: 'Scan cancelled by user', cancelRequested: true }),
  ]);
} else if (action === 'verify') {
  const stale = waitFor(staleId, (scan) => scan.status === 'failed', 30);
  verify(stale.error.includes('reconciled'), 'Abandoned lease was not reconciled');

  const completed = waitFor(scanId, (scan) => terminal.includes(scan.status), 330);
  printjson({
    status: completed.status,
    scanners: completed.scanners,
    error: completed.error,
    scannerErrors: completed.metadata?.scannerErrors,
  });
  verify(completed.status === 'completed' && /^[a-f0-9]{40}$/.test(completed.commitSha),
    'The public repository scan did not complete');
  for (const scanner of ['semgrep', 'trivy', 'gitleaks', 'osv']) {
    verify(completed.scanners.includes(scanner) ||
      completed.metadata?.scannerErrors?.some((diagnostic) => diagnostic.scanner === scanner),
    'Missing scanner execution or diagnostic for ' + scanner);
  }
  verify(completed.metadata?.scannerErrors?.length === 0 || completed.error,
    'Incomplete coverage was not recorded on the scan');
  verify(completed.workerId && completed.heartbeatAt, 'Worker ownership or heartbeat is absent');
  verify(database.findings.countDocuments({ scanId, userId }) === completed.summary.total,
    'Persisted findings do not match the scan summary');
  verify(!database.scans.findOne({ _id: cancelledId }).workerId,
    'The worker acquired a terminal cancelled scan');
  waitFor(scanId, (scan) => scan.workspacePath == null, 15);
} else {
  throw new Error('Unknown queue fixture action');
}
