// Paginated Auth listing shared by scripts and the cleanup job.
async function listAllUsers(auth) {
  const users = [];
  let token;
  do {
    const res = await auth.listUsers(1000, token);
    users.push(...res.users.map((u) => ({
      email: u.email, uid: u.uid, emailVerified: u.emailVerified,
      customClaims: u.customClaims || null, disabled: u.disabled,
      creationTime: u.metadata.creationTime, lastSignInTime: u.metadata.lastSignInTime,
    })));
    token = res.pageToken;
  } while (token);
  return users;
}
module.exports = { listAllUsers };
