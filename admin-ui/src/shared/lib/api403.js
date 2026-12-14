/** 401 ends the session. 403 is RBAC — do not logout. */
export function shouldLogoutOnStatus(status) {
  return status === 401
}
