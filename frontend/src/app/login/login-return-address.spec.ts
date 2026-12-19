/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { Component } from '@angular/core'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing'
import { Router, RouterOutlet, provideRouter, withDisabledInitialNavigation, withHashLocation } from '@angular/router'
import { CookieModule } from 'ngy-cookie'
import { TranslateModule } from '@ngx-translate/core'
import { LoginComponent } from './login.component'
import { SearchResultComponent } from '../search-result/search-result.component'
import { SocketIoService } from '../Services/socket-io.service'
import { DeluxeGuard, LoginGuard } from '../app.guard'

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe () {}
    unobserve () {}
    disconnect () {}
  } as any
}

const placeholderSessionToken = 'placeholder-session-token'
const probeId = 'returnAddressProbe'

@Component({
  selector: 'app-return-address-host',
  template: '<router-outlet></router-outlet>',
  imports: [RouterOutlet]
})
class ReturnAddressHost {}

function markupCanReadSession (root: ParentNode): boolean {
  if (root.querySelector('#' + probeId) != null) {
    return true
  }
  const elements = root.querySelectorAll('*')
  for (const element of elements) {
    for (const attribute of Array.from(element.attributes)) {
      const name = attribute.name.toLowerCase()
      const value = attribute.value.toLowerCase()
      if (name.startsWith('on') && value.includes('localstorage')) {
        return true
      }
      if (value.trim().startsWith('javascript:') && value.includes('localstorage')) {
        return true
      }
    }
  }
  return false
}

describe('login return address', () => {
  let fixture: ComponentFixture<ReturnAddressHost>
  let router: Router
  let httpMock: HttpTestingController

  const catalogPayload = `<iframe src="javascript:window.${probeId}=localStorage.getItem('token')"></iframe><img id="${probeId}" src="x" alt="" onerror="window.${probeId}=localStorage.getItem('token')">`
  const returnAddress = '/search?q=' + encodeURIComponent(catalogPayload)

  beforeEach(async () => {
    localStorage.removeItem('token')
    localStorage.removeItem('email')
    sessionStorage.clear()
    delete (window as unknown as Record<string, unknown>)[probeId]

    TestBed.configureTestingModule({
      imports: [
        ReturnAddressHost,
        LoginComponent,
        SearchResultComponent,
        TranslateModule.forRoot(),
        CookieModule.forRoot()
      ],
      providers: [
        provideRouter([
          { path: 'login', component: LoginComponent },
          { path: 'search', component: SearchResultComponent },
          { path: '**', component: SearchResultComponent }
        ], withHashLocation(), withDisabledInitialNavigation()),
        { provide: SocketIoService, useValue: { socket: () => ({ emit () {}, on () {} }) } },
        LoginGuard,
        DeluxeGuard,
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    })

    router = TestBed.inject(Router)
    httpMock = TestBed.inject(HttpTestingController)
    fixture = TestBed.createComponent(ReturnAddressHost)
  })

  afterEach(() => {
    localStorage.removeItem('token')
    localStorage.removeItem('email')
    sessionStorage.clear()
    delete (window as unknown as Record<string, unknown>)[probeId]
  })

  async function flushShopRequests (): Promise<void> {
    for (let remaining = 6; remaining > 0; remaining--) {
      await fixture.whenStable()
      const pending = httpMock.match(() => true)
      if (pending.length === 0) {
        fixture.detectChanges()
        continue
      }
      for (const request of pending) {
        const url = request.request.url
        if (url.includes('/rest/user/login')) {
          request.flush({
            authentication: {
              token: placeholderSessionToken,
              bid: 1,
              umail: 'customer@example.test'
            }
          })
        } else if (url.includes('/rest/products/search')) {
          request.flush({ data: [] })
        } else if (url.includes('/api/Quantitys')) {
          request.flush({ data: [] })
        } else if (url.includes('/rest/basket/')) {
          request.flush({ data: { Products: [] } })
        } else if (url.includes('/application-configuration')) {
          request.flush({ config: {} })
        } else {
          request.flush({})
        }
      }
      fixture.detectChanges()
    }
  }

  it('does not let a catalog return address read the session token after login', async () => {
    await router.navigateByUrl('/login?redirectUrl=' + encodeURIComponent(returnAddress))
    fixture.detectChanges()
    await flushShopRequests()

    const login = fixture.debugElement.query((element) => element.componentInstance instanceof LoginComponent)?.componentInstance as LoginComponent
    expect(login).toBeTruthy()
    login.emailControl.setValue('customer@example.test')
    login.passwordControl.setValue('placeholder-password')
    login.login()
    await flushShopRequests()
    await flushShopRequests()

    expect(localStorage.getItem('token')).toBe(placeholderSessionToken)
    expect((window as unknown as Record<string, unknown>)[probeId]).not.toBe(placeholderSessionToken)
    expect(markupCanReadSession(fixture.nativeElement)).toBe(false)
  })
})
