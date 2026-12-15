/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { isPrivilegedSupportAccount, meetsPrivilegedPasswordPolicy, violatesPrivilegedPasswordPolicy } from '../../lib/passwordPolicy'

void describe('passwordPolicy', () => {
  void it('treats support@ accounts as privileged', () => {
    assert.equal(isPrivilegedSupportAccount('support@example.test'), true)
    assert.equal(isPrivilegedSupportAccount('SUPPORT@example.test'), true)
    assert.equal(isPrivilegedSupportAccount('customer@example.test'), false)
    assert.equal(isPrivilegedSupportAccount(undefined), false)
  })

  void it('accepts passwords with 12 to 30 characters from all required classes', () => {
    assert.equal(meetsPrivilegedPasswordPolicy('Placeholder1!'), true)
  })

  void it('rejects short, overlong, incomplete or non-string passwords', () => {
    assert.equal(meetsPrivilegedPasswordPolicy('short'), false)
    assert.equal(meetsPrivilegedPasswordPolicy('Placehold1!'), false)
    assert.equal(meetsPrivilegedPasswordPolicy('Placeholder1!'.repeat(3)), false)
    assert.equal(meetsPrivilegedPasswordPolicy('placeholder1!'), false)
    assert.equal(meetsPrivilegedPasswordPolicy('PLACEHOLDER1!'), false)
    assert.equal(meetsPrivilegedPasswordPolicy('Placeholderx!'), false)
    assert.equal(meetsPrivilegedPasswordPolicy('Placeholder12'), false)
    assert.equal(meetsPrivilegedPasswordPolicy(123456789012), false)
    assert.equal(meetsPrivilegedPasswordPolicy(['Placeholder1!']), false)
  })

  void it('only enforces the policy for privileged accounts', () => {
    assert.equal(violatesPrivilegedPasswordPolicy('support@example.test', 'short'), true)
    assert.equal(violatesPrivilegedPasswordPolicy('support@example.test', 'Placeholder1!'), false)
    assert.equal(violatesPrivilegedPasswordPolicy('customer@example.test', 'short'), false)
  })
})
