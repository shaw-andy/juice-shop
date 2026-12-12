/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { provideHttpClientTesting, HttpTestingController } from '@angular/common/http/testing'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { MatCardModule } from '@angular/material/card'
import { MatTableModule } from '@angular/material/table'
import { ActivatedRoute, Router, RouterModule } from '@angular/router'
import { TranslateModule } from '@ngx-translate/core'
import { TrackResultComponent } from './track-result.component'

const iframePayload = '<iframe src="javascript:alert(`xss`)">'
const imagePayload = '<img src=x onerror=alert(localStorage.token)>'

describe('TrackResultComponent order id rendering', () => {
  let fixture: ComponentFixture<TrackResultComponent>
  let httpMock: HttpTestingController
  let router: Router

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [
        TranslateModule.forRoot(),
        RouterModule.forRoot([
          { path: 'track-result', component: TrackResultComponent },
          { path: 'track-result/new', component: TrackResultComponent, data: { type: 'new' } }
        ], { useHash: true }),
        MatCardModule,
        MatTableModule,
        TrackResultComponent
      ],
      providers: [
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    }).compileComponents()

    fixture = TestBed.createComponent(TrackResultComponent)
    httpMock = TestBed.inject(HttpTestingController)
    router = TestBed.inject(Router)
  })

  afterEach(() => {
    httpMock.verify()
    localStorage.removeItem('token')
  })

  function renderOrderId (routePath: string, payload: string): HTMLElement {
    const parsed = router.parseUrl(routePath + '?id=' + encodeURIComponent(payload))
    expect(parsed.queryParams.id).toBe(payload)
    const route = TestBed.inject(ActivatedRoute)
    route.snapshot.queryParams = parsed.queryParams
    fixture.detectChanges()
    const req = httpMock.expectOne(request => request.url.includes('/rest/track-order/'))
    expect(req.request.method).toBe('GET')
    expect(decodeURIComponent(req.request.url.split('/rest/track-order/')[1])).toBe(payload)
    req.flush({
      status: 'success',
      data: [{ orderId: payload, products: [], eta: '1', bonus: 0 }]
    })
    fixture.detectChanges()
    return fixture.nativeElement.querySelector('h1') as HTMLElement
  }

  it('renders an iframe tracking id as text on the order status page', () => {
    const heading = renderOrderId('/track-result', iframePayload)
    expect(heading.querySelector('iframe')).toBeNull()
    expect(heading.textContent).toContain(iframePayload)
  })

  it('renders an image-handler tracking id as text on the new-order status page', () => {
    localStorage.setItem('token', 'placeholder-session-token')
    const heading = renderOrderId('/track-result/new', imagePayload)
    expect(heading.querySelector('img')).toBeNull()
    expect(heading.textContent).toContain(imagePayload)
    expect(heading.innerHTML).not.toContain('placeholder-session-token')
  })
})
