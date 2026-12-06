/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  checkLocalXssChallenge,
  checkSvgInjectionChallenge,
  matchesLocalXssPayload,
  matchesSvgInjectionPayload,
  matchesXssBonusPayload
} from '../../lib/startup/registerWebsocketEvents'

const localXssPayload = '<iframe src="javascript:alert(`xss`)">'
const svgPayload = '../../../redirect?to=https://cataas.com/cat?x=https://github.com/juice-shop/juice-shop'

void describe('registerWebsocketEvents', () => {
  void describe('matchesLocalXssPayload', () => {
    void it('rejects non-string payloads without throwing', () => {
      assert.equal(matchesLocalXssPayload({ includes: localXssPayload }), false)
      assert.equal(matchesLocalXssPayload([localXssPayload]), false)
      assert.equal(matchesLocalXssPayload(1), false)
      assert.equal(matchesLocalXssPayload(null), false)
      assert.equal(matchesLocalXssPayload(undefined), false)
      assert.doesNotThrow(() => { checkLocalXssChallenge({ includes: localXssPayload }) })
    })

    void it('matches only the iframe payload', () => {
      assert.equal(matchesLocalXssPayload(localXssPayload), true)
      assert.equal(matchesLocalXssPayload('hello'), false)
      assert.equal(matchesXssBonusPayload(localXssPayload), false)
      assert.equal(matchesXssBonusPayload({ includes: localXssPayload }), false)
    })
  })

  void describe('matchesSvgInjectionPayload', () => {
    void it('rejects non-string payloads without throwing', () => {
      assert.equal(matchesSvgInjectionPayload([svgPayload]), false)
      assert.equal(matchesSvgInjectionPayload({ match: () => [svgPayload] }), false)
      assert.equal(matchesSvgInjectionPayload(1), false)
      assert.equal(matchesSvgInjectionPayload(null), false)
      assert.doesNotThrow(() => { checkSvgInjectionChallenge([svgPayload]) })
    })

    void it('matches only an allowlisted redirect payload', () => {
      assert.equal(matchesSvgInjectionPayload(svgPayload), true)
      assert.equal(matchesSvgInjectionPayload('../../../redirect?to=https://cataas.com/cat'), false)
      assert.equal(matchesSvgInjectionPayload('https://cataas.com/cat'), false)
    })
  })
})
