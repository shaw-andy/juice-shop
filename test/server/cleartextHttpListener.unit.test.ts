/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'

function resourceBodies (source: string, type: string): string[] {
  const bodies: string[] = []
  const marker = new RegExp(`resource\\s+"${type}"\\s+"[^"]+"\\s*\\{`, 'g')
  for (const match of source.matchAll(marker)) {
    const open = (match.index ?? 0) + match[0].length - 1
    let depth = 0
    for (let i = open; i < source.length; i++) {
      if (source[i] === '{') depth++
      else if (source[i] === '}') {
        depth--
        if (depth === 0) {
          bodies.push(source.slice(open + 1, i))
          break
        }
      }
    }
  }
  return bodies
}

function attribute (body: string, name: string): string | undefined {
  const match = body.match(new RegExp(`(?:^|\\n)\\s*${name}\\s*=\\s*([^\\n]+)`))
  return match?.[1]?.trim()
}

function forwardsCleartextHttp (body: string): boolean {
  const port = attribute(body, 'port')
  const protocol = attribute(body, 'protocol')
  if (port !== '80' || protocol !== '"HTTP"') return false
  return /(?:^|\n)\s*type\s*=\s*"forward"/.test(body)
}

void describe('shop load balancer cleartext listener', () => {
  void it('does not forward internet HTTP to the application', () => {
    const source = fs.readFileSync(path.resolve('infrastructure/terraform/networking.tf'), 'utf8')
    const listeners = resourceBodies(source, 'aws_lb_listener')
    const forwarding = listeners.filter(forwardsCleartextHttp)
    assert.equal(forwarding.length, 0)
  })
})
