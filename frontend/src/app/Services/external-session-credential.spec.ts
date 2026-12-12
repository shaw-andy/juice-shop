/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type HttpHeaders, HTTP_INTERCEPTORS, provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { of } from 'rxjs'
import { environment } from '../../environments/environment'
import { CtfSystemWideNotificationComponent } from '../ctf-system-wide-notification/ctf-system-wide-notification.component'
import { ConfigurationService } from './configuration.service'
import { CtfSystemWideNotificationService } from './ctf-system-wide-notification.service'
import { RequestInterceptor } from './request.interceptor'
import { UserService } from './user.service'

const SESSION_TOKEN = 'session-token-placeholder'
const VISITOR_EMAIL = 'visitor@example.test'
const NOTIFICATION_URL = 'http://notifications.example.test/banner'

// Hosts that share the shop's hostname string but are a different origin.
const EXTERNAL_NOTIFICATION_URLS = [
  NOTIFICATION_URL,
  'http://localhost:3000.notifications.example.test/banner',
  'http://localhost:3000@notifications.example.test/banner',
  'https://localhost:3000/banner'
]

function expectNoShopCredentials (headers: HttpHeaders) {
  expect(headers.get('Authorization')).toBeNull()
  expect(headers.get('X-User-Email')).toBeNull()
}

function expectShopSession (headers: HttpHeaders) {
  expect(headers.get('Authorization')).toBe(`Bearer ${SESSION_TOKEN}`)
}

describe('shop session credentials on outbound requests', () => {
  let httpMock: HttpTestingController

  beforeEach(() => {
    localStorage.setItem('token', SESSION_TOKEN)
    localStorage.setItem('email', VISITOR_EMAIL)
    TestBed.configureTestingModule({
      providers: [
        { provide: HTTP_INTERCEPTORS, useClass: RequestInterceptor, multi: true },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    })
    httpMock = TestBed.inject(HttpTestingController)
  })

  afterEach(() => {
    localStorage.removeItem('token')
    localStorage.removeItem('email')
    httpMock.verify()
  })

  it.each(EXTERNAL_NOTIFICATION_URLS)('does not attach the session to notification URL %s', (url) => {
    const service = TestBed.inject(CtfSystemWideNotificationService)
    service.fetchNotification(url).subscribe()

    const req = httpMock.expectOne(url)
    expect(req.request.method).toBe('GET')
    expectNoShopCredentials(req.request.headers)
    req.flush({ message: 'banner', enabled: true, updatedAt: '2026-01-01T00:00:00Z' })
  })

  it('does not attach the shop session when the Google profile request runs', () => {
    const service = TestBed.inject(UserService)
    service.oauthLogin('google-access-placeholder').subscribe()

    const req = httpMock.expectOne('https://www.googleapis.com/oauth2/v1/userinfo?alt=json&access_token=google-access-placeholder')
    expect(req.request.method).toBe('GET')
    expectNoShopCredentials(req.request.headers)
    req.flush({ id: 'google-profile' })
  })

  it('still attaches the session to shop-origin requests', () => {
    const service = TestBed.inject(CtfSystemWideNotificationService)
    const shopUrls = [
      `${environment.hostServer}/rest/basket/1`,
      '/rest/basket/1',
      `${environment.hostServer}/api/Users/1`,
      `${environment.hostServer}/profile`
    ]

    for (const url of shopUrls) {
      service.fetchNotification(url).subscribe()
      const req = httpMock.expectOne(url)
      expectShopSession(req.request.headers)
      req.flush({ message: 'banner', enabled: true, updatedAt: '2026-01-01T00:00:00Z' })
    }
  })
})

describe('capture-the-flag banner poll', () => {
  let httpMock: HttpTestingController
  let fixture: ComponentFixture<CtfSystemWideNotificationComponent>
  let configurationService: { getApplicationConfiguration: ReturnType<typeof vi.fn> }

  beforeEach(async () => {
    localStorage.setItem('token', SESSION_TOKEN)
    localStorage.setItem('email', VISITOR_EMAIL)
    configurationService = {
      getApplicationConfiguration: vi.fn().mockReturnValue(of({
        ctf: {
          systemWideNotifications: {
            url: NOTIFICATION_URL,
            pollFrequencySeconds: 30
          }
        }
      }))
    }

    await TestBed.configureTestingModule({
      imports: [CtfSystemWideNotificationComponent],
      providers: [
        { provide: ConfigurationService, useValue: configurationService },
        { provide: HTTP_INTERCEPTORS, useClass: RequestInterceptor, multi: true },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    }).compileComponents()

    httpMock = TestBed.inject(HttpTestingController)
    fixture = TestBed.createComponent(CtfSystemWideNotificationComponent)
  })

  afterEach(() => {
    fixture.componentInstance.ngOnDestroy()
    localStorage.removeItem('token')
    localStorage.removeItem('email')
    httpMock.verify()
  })

  it('polls the configured notification URL without the signed-in session', () => {
    fixture.detectChanges()

    const req = httpMock.expectOne(NOTIFICATION_URL)
    expect(req.request.method).toBe('GET')
    expectNoShopCredentials(req.request.headers)
    req.flush({ message: 'hello', enabled: true, updatedAt: '2026-01-01T00:00:00Z' })

    expect(fixture.componentInstance.notification).toEqual({
      message: 'hello',
      enabled: true,
      updatedAt: '2026-01-01T00:00:00Z'
    })
  })
})
