/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ChildProcess, spawn } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { provideHttpClient, withInterceptorsFromDi, HTTP_INTERCEPTORS } from '@angular/common/http'
import { ReactiveFormsModule } from '@angular/forms'
import { MatFormFieldModule } from '@angular/material/form-field'
import { MatInputModule } from '@angular/material/input'
import { MatCardModule } from '@angular/material/card'
import { MatRadioModule } from '@angular/material/radio'
import { MatButtonModule } from '@angular/material/button'
import { TranslateModule } from '@ngx-translate/core'
import { of } from 'rxjs'
import { DataExportComponent } from './data-export.component'
import { DataSubjectService } from '../Services/data-subject.service'
import { ImageCaptchaService } from '../Services/image-captcha.service'
import { RequestInterceptor } from '../Services/request.interceptor'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..')
const origin = 'http://localhost:3000'
const victimEmail = 'export-victim@example.test'
const attackerEmail = 'export-attacker@example.test'
const placeholderPassword = 'example-password'

function markup (marker: string): string {
  return `<img src=x id=${marker} onerror=window.exportXss=1>`
}

describe('Data export HTML parsing', () => {
  let server: ChildProcess
  let serverLog: string
  let fixture: ComponentFixture<DataExportComponent>
  let component: DataExportComponent
  let victimToken: string
  let attackerToken: string
  let victimBasketId: number
  let popup: Document
  const downloads: Blob[] = []

  async function api (urlPath: string, init: RequestInit = {}): Promise<Response> {
    const response = await fetch(origin + urlPath, init)
    return response
  }

  async function registerAndLogin (email: string): Promise<{ token: string, bid: number }> {
    const registered = await api('/api/Users/', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email,
        password: placeholderPassword,
        passwordRepeat: placeholderPassword
      })
    })
    if (registered.status !== 201 && registered.status !== 200) {
      throw new Error(`register ${email} failed: ${registered.status} ${await registered.text()}`)
    }
    const loggedIn = await api('/rest/user/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password: placeholderPassword })
    })
    if (loggedIn.status !== 200) {
      throw new Error(`login ${email} failed: ${loggedIn.status} ${await loggedIn.text()}`)
    }
    const body = await loggedIn.json() as { authentication: { token: string, bid: number } }
    return { token: body.authentication.token, bid: body.authentication.bid }
  }

  async function exportDocument (): Promise<void> {
    popup = document.implementation.createHTMLDocument('export')
    downloads.length = 0
    vi.spyOn(window, 'open').mockImplementation(() => ({ document: popup, close () {} }) as unknown as Window)
    localStorage.setItem('token', victimToken)
    localStorage.removeItem('lstdtxprt')
    component.presenceOfCaptcha = false
    component.formatControl.setValue('1')
    component.confirmation = null
    component.error = null
    component.userData = null
    component.save()
    await vi.waitFor(() => {
      expect(component.confirmation ?? component.error).toBeTruthy()
    }, { timeout: 15000 })
  }

  async function deliveredText (): Promise<string> {
    const blobText = (await Promise.all(downloads.map(async blob => await blob.text()))).join('\n')
    return [
      component.userData,
      popup.documentElement?.textContent,
      fixture.nativeElement.textContent,
      blobText
    ].filter(value => value != null).join('\n')
  }

  beforeAll(async () => {
    serverLog = ''
    server = spawn(process.execPath, [
      '--import', './test/api/helpers/test-env.mjs',
      '--import', 'tsx',
      './test/api/helpers/listen-in-memory.ts'
    ], {
      cwd: repoRoot,
      env: { ...process.env, PORT: '3000', NODE_ENV: 'test' },
      stdio: ['ignore', 'pipe', 'pipe']
    })
    server.stdout?.on('data', (chunk: Buffer) => { serverLog += chunk.toString() })
    server.stderr?.on('data', (chunk: Buffer) => { serverLog += chunk.toString() })
    const started = Date.now()
    while (!serverLog.includes('READY 3000')) {
      if (server.exitCode != null) {
        throw new Error(`in-memory server exited ${server.exitCode}: ${serverLog}`)
      }
      if (Date.now() - started > 90000) {
        throw new Error(`in-memory server did not start: ${serverLog}`)
      }
      await new Promise(resolve => setTimeout(resolve, 100))
    }
    const victim = await registerAndLogin(victimEmail)
    const attacker = await registerAndLogin(attackerEmail)
    victimToken = victim.token
    victimBasketId = victim.bid
    attackerToken = attacker.token
  }, 120000)

  afterAll(() => {
    server?.kill('SIGTERM')
  })

  beforeEach(async () => {
    downloads.length = 0
    vi.restoreAllMocks()
    vi.spyOn(URL, 'createObjectURL').mockImplementation((value: Blob | MediaSource) => {
      if (value instanceof Blob) downloads.push(value)
      return 'blob:export'
    })
    TestBed.configureTestingModule({
      imports: [
        TranslateModule.forRoot(),
        MatFormFieldModule,
        ReactiveFormsModule,
        MatInputModule,
        MatCardModule,
        MatRadioModule,
        MatButtonModule,
        DataExportComponent
      ],
      providers: [
        DataSubjectService,
        RequestInterceptor,
        { provide: HTTP_INTERCEPTORS, useClass: RequestInterceptor, multi: true },
        {
          provide: ImageCaptchaService,
          useValue: { getCaptcha: vi.fn().mockReturnValue(of({ image: '<svg></svg>' })) }
        },
        provideHttpClient(withInterceptorsFromDi())
      ]
    })
    fixture = TestBed.createComponent(DataExportComponent)
    component = fixture.componentInstance
    fixture.detectChanges()
  })

  afterEach(() => {
    TestBed.resetTestingModule()
    vi.restoreAllMocks()
  })

  async function expectExportIsNotParsedAsHtml (marker: string): Promise<void> {
    await exportDocument()
    const delivered = await deliveredText()
    expect(delivered, `export did not include ${marker}. error=${JSON.stringify(component.error)} log=${serverLog.slice(-500)}`).toContain(marker)
    expect(popup.getElementById(marker), `export wrote ${marker} into an HTML document`).toBeNull()
    expect(fixture.nativeElement.querySelector('#' + marker)).toBeNull()
  }

  it('does not parse a review message stored under the customer email as HTML', async () => {
    const marker = 'exportxssreview'
    const created = await api('/rest/products/1/reviews', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: markup(marker), author: victimEmail })
    })
    expect(created.status).toBe(201)
    await expectExportIsNotParsedAsHtml(marker)
  })

  it('does not parse a review message overwritten by another customer as HTML', async () => {
    const marker = 'exportxsspatch'
    const created = await api('/rest/products/1/reviews', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: 'plain review', author: victimEmail })
    })
    expect(created.status).toBe(201)
    const listed = await api('/rest/products/1/reviews')
    const reviews = (await listed.json()).data as { _id: string, author: string, message: string }[]
    const review = reviews.find(item => item.author === victimEmail && item.message === 'plain review')
    expect(review?._id).toBeTruthy()
    const patched = await api('/rest/products/reviews', {
      method: 'PATCH',
      headers: {
        'content-type': 'application/json',
        Authorization: 'Bearer ' + attackerToken
      },
      body: JSON.stringify({ id: review?._id, message: markup(marker) })
    })
    expect(patched.status).toBe(200)
    await expectExportIsNotParsedAsHtml(marker)
  })

  it('does not parse a product name changed without a login as HTML after the customer orders it', async () => {
    const marker = 'exportxssname'
    const renamed = await api('/api/Products/1', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: markup(marker) })
    })
    expect(renamed.status).toBe(200)
    const added = await api('/api/BasketItems', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: 'Bearer ' + victimToken
      },
      body: JSON.stringify({ ProductId: 1, BasketId: victimBasketId, quantity: 1 })
    })
    expect(added.status, await added.clone().text()).toBe(200)
    const ordered = await api('/rest/basket/' + victimBasketId + '/checkout', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: 'Bearer ' + victimToken
      },
      body: JSON.stringify({})
    })
    expect(ordered.status, await ordered.clone().text()).toBe(200)
    await expectExportIsNotParsedAsHtml(marker)
  })
})
