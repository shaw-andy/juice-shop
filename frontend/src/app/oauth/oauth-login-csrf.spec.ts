/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing'
import { HTTP_INTERCEPTORS, provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { ActivatedRoute, RouterModule, UrlSegment } from '@angular/router'
import { CookieModule, CookieService } from 'ngy-cookie'
import { TranslateModule } from '@ngx-translate/core'
import { MatCardModule } from '@angular/material/card'
import { ReactiveFormsModule } from '@angular/forms'

import { OAuthComponent } from './oauth.component'
import { LoginComponent } from '../login/login.component'
import { oauthMatcher } from '../app.routing'
import { AddressService } from '../Services/address.service'
import { PaymentService } from '../Services/payment.service'
import { RequestInterceptor } from '../Services/request.interceptor'
import { WindowRefService } from '../Services/window-ref.service'

const ATTACKER_ACCESS_TOKEN = 'attacker-controlled-access-token'
const ATTACKER_EMAIL = 'attacker@example.test'
const PLACEHOLDER_SHOP_SESSION = 'placeholder-shop-session'

describe('Google sign-in login CSRF', () => {
    let advertisedState: string | null

    beforeAll(() => {
        advertisedState = stateAdvertisedByStartingGoogleLogin()
        TestBed.resetTestingModule()
        clearBrowserSession()
    })

    it('does not keep a shop session when an existing Google account token arrives without a sign-in this browser started', () => {
        const state = advertisedState ?? 'attacker-supplied-state'
        openUnsolicitedCallback(`access_token=${ATTACKER_ACCESS_TOKEN}&token_type=Bearer&state=${state}`, true)
    })

    it('does not keep a shop session when a new Google account token arrives without a sign-in this browser started', () => {
        const state = advertisedState ?? 'attacker-supplied-state'
        openUnsolicitedCallback(`access_token=${ATTACKER_ACCESS_TOKEN}&token_type=Bearer&state=${state}`, false)
    })

    it('does not keep a shop session when the callback link carries only an access token for an existing account', () => {
        openUnsolicitedCallback(`access_token=${ATTACKER_ACCESS_TOKEN}&token_type=Bearer`, true)
    })

    it('does not keep a shop session when the callback link carries only an access token for a new account', () => {
        openUnsolicitedCallback(`access_token=${ATTACKER_ACCESS_TOKEN}&token_type=Bearer`, false)
    })
})

function stateAdvertisedByStartingGoogleLogin (): string | null {
    const replace = vi.fn()
    TestBed.configureTestingModule({
        imports: [
            RouterModule.forRoot([]),
            ReactiveFormsModule,
            CookieModule.forRoot(),
            TranslateModule.forRoot(),
            MatCardModule,
            LoginComponent
        ],
        providers: [
            {
                provide: WindowRefService,
                useValue: {
                    nativeWindow: {
                        location: {
                            protocol: 'http:',
                            host: 'localhost:3000',
                            replace
                        }
                    }
                }
            },
            provideHttpClient(withInterceptorsFromDi()),
            provideHttpClientTesting()
        ]
    })
    const fixture = TestBed.createComponent(LoginComponent)
    fixture.componentInstance.clientId = 'placeholder-client-id'
    fixture.componentInstance.redirectUri = 'http://localhost:3000'
    fixture.componentInstance.googleLogin()
    const target = String(replace.mock.calls[0][0])
    return new URL(target).searchParams.get('state')
}

function openUnsolicitedCallback (hashQuery: string, accountAlreadyExists: boolean) {
    clearBrowserSession()
    const href = `http://localhost:3000/profile#${hashQuery}`
    window.history.replaceState({}, '', href)
    if (!window.location.href.includes(`#access_token=${ATTACKER_ACCESS_TOKEN}`)) {
        throw new Error('The test could not place the access token on the page address')
    }

    const params = (window.location.href).substr(window.location.href.indexOf('#'))
    const matched = oauthMatcher([new UrlSegment('profile', {})])

    TestBed.resetTestingModule()
    TestBed.configureTestingModule({
        imports: [
            RouterModule.forRoot([
                { path: '', redirectTo: '/search', pathMatch: 'full' },
                { path: 'login', children: [] },
                { path: 'search', children: [] }
            ]),
            CookieModule.forRoot(),
            TranslateModule.forRoot(),
            MatCardModule,
            OAuthComponent
        ],
        providers: [
            { provide: ActivatedRoute, useValue: { snapshot: { data: { params } } } },
            { provide: HTTP_INTERCEPTORS, useClass: RequestInterceptor, multi: true },
            provideHttpClient(withInterceptorsFromDi()),
            provideHttpClientTesting()
        ]
    })

    const httpMock = TestBed.inject(HttpTestingController)
    const cookieService = TestBed.inject(CookieService)
    cookieService.removeAll()

    if (matched) {
        const fixture: ComponentFixture<OAuthComponent> = TestBed.createComponent(OAuthComponent)
        fixture.detectChanges()
        answerOauthRequests(httpMock, accountAlreadyExists)
    }

    const addressService = TestBed.inject(AddressService)
    const paymentService = TestBed.inject(PaymentService)
    addressService.save({
        fullName: 'Victim Name',
        mobileNum: '1111111111',
        zipCode: '00000',
        streetAddress: '1 Victim Street',
        city: 'Testville',
        country: 'Testland'
    }).subscribe({ error () {} })
    paymentService.save({
        fullName: 'Victim Name',
        cardNum: '0000000000000000',
        expMonth: '01',
        expYear: '2099'
    }).subscribe({ error () {} })

    const addressRequest = httpMock.expectOne((req) => req.url.includes('/api/Addresss'))
    const cardRequest = httpMock.expectOne((req) => req.url.includes('/api/Cards'))
    const addressAuthorization = addressRequest.request.headers.get('Authorization')
    const cardAuthorization = cardRequest.request.headers.get('Authorization')
    addressRequest.flush({ data: { id: 1, city: 'Testville' } })
    cardRequest.flush({ data: { id: 1 } })
    httpMock.verify()

    expect(addressAuthorization).toBeNull()
    expect(cardAuthorization).toBeNull()
    expect(localStorage.getItem('token')).toBeNull()
    expect(sessionStorage.getItem('bid')).toBeNull()
    expect(cookieService.get('token')).toBeFalsy()

    clearBrowserSession()
    cookieService.removeAll()
}

function answerOauthRequests (httpMock: HttpTestingController, accountAlreadyExists: boolean) {
    for (let step = 0; step < 8; step++) {
        const open = httpMock.match((req) => req.url.startsWith('https://www.googleapis.com/') || req.url.includes('/api/Users') || req.url.includes('/rest/user/login'))
        if (open.length === 0) {
            return
        }
        for (const req of open) {
            const url = req.request.url
            if (url.startsWith('https://www.googleapis.com/oauth2/v1/userinfo')) {
                expect(url).toContain(`access_token=${ATTACKER_ACCESS_TOKEN}`)
                req.flush({ id: 'attacker-google-subject', email: ATTACKER_EMAIL, verified_email: true })
            } else if (url.includes('/api/Users')) {
                expect(req.request.body.email).toBe(ATTACKER_EMAIL)
                if (accountAlreadyExists) {
                    req.flush({ message: 'exists' }, { status: 400, statusText: 'Bad Request' })
                } else {
                    req.flush({ data: { id: 1, email: ATTACKER_EMAIL } })
                }
            } else if (url.includes('/rest/user/login')) {
                expect(req.request.body.email).toBe(ATTACKER_EMAIL)
                req.flush({
                    authentication: {
                        token: PLACEHOLDER_SHOP_SESSION,
                        bid: 99,
                        umail: ATTACKER_EMAIL
                    }
                })
            } else {
                req.flush({})
            }
        }
    }
}

function clearBrowserSession () {
    localStorage.clear()
    sessionStorage.clear()
}
