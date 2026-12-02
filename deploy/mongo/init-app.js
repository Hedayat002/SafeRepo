const username = process.env.SAFEREPO_MONGO_APP_USER;
const password = process.env.SAFEREPO_MONGO_APP_PASSWORD;

if (!username || !password || username === process.env.MONGO_INITDB_ROOT_USERNAME) {
  throw new Error('Set distinct application and administrator credentials for embedded MongoDB');
}

db.getSiblingDB('saferepo').createUser({
  user: username,
  pwd: password,
  roles: [{ role: 'readWrite', db: 'saferepo' }],
});
