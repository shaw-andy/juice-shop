/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { TranslateModule } from '@ngx-translate/core'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { LastLoginIpComponent } from './last-login-ip.component'

const MARKUP = '<img id="last-login-xss" src="x" onerror="window.__lastLoginMarker=1">'
const FRAME = '<iframe src="javascript:alert(`xss`)">'

function sessionWithAddress (lastLoginIp: string) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode({ data: { lastLoginIp } })}.fixture`
}

describe('LastLoginIpComponent login address rendering', () => {
  let fixture: ComponentFixture<LastLoginIpComponent>

  beforeEach(async () => {
    localStorage.clear()
    delete (window as unknown as { __lastLoginMarker?: number }).__lastLoginMarker
    await TestBed.configureTestingModule({
      imports: [
        LastLoginIpComponent,
        TranslateModule.forRoot()
      ]
    }).compileComponents()
  })

  afterEach(() => {
    localStorage.clear()
  })

  async function renderAddress (lastLoginIp: string) {
    localStorage.setItem('token', sessionWithAddress(lastLoginIp))
    fixture = TestBed.createComponent(LastLoginIpComponent)
    fixture.detectChanges()
    await fixture.whenStable()
    await new Promise((resolve) => setTimeout(resolve, 50))
    return fixture.nativeElement.querySelector('dd') as HTMLElement
  }

  it('shows a stored image handler as text', async () => {
    const address = await renderAddress(MARKUP)

    expect(address.querySelector('img')).toBeNull()
    expect(address.querySelector('#last-login-xss')).toBeNull()
    expect(address.innerHTML.toLowerCase()).not.toContain('<img')
    expect(address.textContent).toContain(MARKUP)
    expect((window as unknown as { __lastLoginMarker?: number }).__lastLoginMarker).toBeUndefined()
  })

  it('shows a stored frame as text', async () => {
    const address = await renderAddress(FRAME)

    expect(address.querySelector('iframe')).toBeNull()
    expect(address.innerHTML.toLowerCase()).not.toContain('<iframe')
    expect(address.textContent).toContain(FRAME)
  })
})
