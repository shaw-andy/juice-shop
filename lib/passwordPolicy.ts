/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

export function isPrivilegedSupportAccount (email: string | null | undefined) {
  return typeof email === 'string' && /^support@/i.test(email)
}

export function meetsPrivilegedPasswordPolicy (password: unknown) {
  if (typeof password !== 'string') return false
  return password.length >= 12 &&
    password.length <= 30 &&
    /[a-z]/.test(password) &&
    /[A-Z]/.test(password) &&
    /\d/.test(password) &&
    /[@$!%*?&]/.test(password)
}

export function violatesPrivilegedPasswordPolicy (email: string | null | undefined, password: unknown) {
  return isPrivilegedSupportAccount(email) && !meetsPrivilegedPasswordPolicy(password)
}
