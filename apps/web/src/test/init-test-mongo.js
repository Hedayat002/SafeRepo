/* global db */
const project = /^saferepo-test-([a-f0-9]{32})$/.exec(process.env.SAFEREPO_TEST_PROJECT ?? '');
if (!project) {
  throw new Error('MongoDB test initialization requires a fresh saferepo-test project name');
}

const [, id] = project;
const database = `saferepo_test_${id}`;
db.getSiblingDB(database).createUser({
  user: 'saferepo-test',
  pwd: `disposable-${id}`,
  roles: [{ role: 'readWrite', db: database }],
});
