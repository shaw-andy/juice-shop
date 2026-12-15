/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

export const MIN_PASSWORD_LENGTH = 10

export const PASSWORD_POLICY_MESSAGE = `Password must be at least ${MIN_PASSWORD_LENGTH} characters long and must not be a commonly used password.`

const commonPasswords = new Set([
  '0123456789',
  '1234567890',
  '12345678910',
  '123456789a',
  '1q2w3e4r5t',
  '1qaz2wsx3edc',
  'abcdefghij',
  'abc1234567',
  'administrator',
  'iloveyou123',
  'letmein123',
  'password01',
  'password12',
  'password123',
  'password1234',
  'passw0rd123',
  'qwerty1234',
  'qwerty12345',
  'qwerty123456',
  'qwertyuiop',
  'welcome123',
  'zaq12wsxcde'
])

export function isAcceptablePassword (password: unknown): boolean {
  if (typeof password !== 'string') {
    return false
  }
  const trimmed = password.trim()
  if (trimmed.length < MIN_PASSWORD_LENGTH) {
    return false
  }
  if (new Set(trimmed).size === 1) {
    return false
  }
  return !commonPasswords.has(trimmed.toLowerCase())
}
