/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { provideZoneChangeDetection } from '@angular/core'
import { TestBed } from '@angular/core/testing'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing'
import { provideRouter, withHashLocation } from '@angular/router'
import { RouterTestingHarness } from '@angular/router/testing'
import { TranslateModule } from '@ngx-translate/core'
import { CookieModule } from 'ngy-cookie'
import { LoginGuard } from '../../app.guard'
import { ChatbotComponent } from '../chatbot.component'
import { ChatConversationComponent } from './chat-conversation.component'

const CONVERSATION_ID = 'repeated-initial-message'

describe('ChatConversationComponent repeated initialMessage query', () => {
    beforeEach(() => {
        localStorage.clear()
        TestBed.configureTestingModule({
            teardown: { destroyAfterEach: true },
            imports: [
                TranslateModule.forRoot(),
                CookieModule.forRoot()
            ],
            providers: [
                provideZoneChangeDetection(),
                provideRouter([
                    {
                        path: 'chatbot',
                        component: ChatbotComponent,
                        children: [
                            { path: 'conversation/:id', component: ChatConversationComponent }
                        ]
                    }
                ], withHashLocation()),
                provideHttpClient(withInterceptorsFromDi()),
                provideHttpClientTesting(),
                LoginGuard
            ]
        })
    })

    afterEach(() => {
        const http = TestBed.inject(HttpTestingController)
        http.match(() => true).forEach(req => {
            if (!req.cancelled) {
                req.flush({})
            }
        })
        http.verify()
        localStorage.clear()
    })

    it('keeps rendering a conversation opened with one opening-message parameter', async () => {
        const harness = await RouterTestingHarness.create()
        const once = `/chatbot/conversation/${CONVERSATION_ID}?initialMessage=Hello%20shopper`
        const again = `/chatbot/conversation/${CONVERSATION_ID}`

        await harness.navigateByUrl(once)
        expect(conversationRoot(harness).querySelector('.chat-window')).toBeTruthy()
        expect(conversationRoot(harness).textContent).toContain('Hello shopper')
        expect(() => { harness.detectChanges() }).not.toThrow()

        await finishChatRequests()
        expect(() => { harness.detectChanges() }).not.toThrow()
        expect(conversationRoot(harness).querySelector('.chat-window')).toBeTruthy()
        expect(conversationRoot(harness).querySelector('.input-area')).toBeTruthy()

        await harness.navigateByUrl(again)
        expect(() => { harness.detectChanges() }).not.toThrow()
        expect(conversationRoot(harness).textContent).toContain('Hello shopper')
        expect(conversationRoot(harness).querySelector('.input-area')).toBeTruthy()
    })

    it('keeps rendering when the opening-message parameter is repeated, including after it is stored', async () => {
        const harness = await RouterTestingHarness.create()
        const repeated = `/chatbot/conversation/${CONVERSATION_ID}?initialMessage=first&initialMessage=second`
        const reopened = `/chatbot/conversation/${CONVERSATION_ID}`

        await harness.navigateByUrl(repeated)
        expect(() => { harness.detectChanges() }).not.toThrow()
        expect(conversationRoot(harness).querySelector('.chat-window')).toBeTruthy()
        expect(conversationRoot(harness).querySelector('.input-area')).toBeTruthy()

        await finishChatRequests()
        expect(() => { harness.detectChanges() }).not.toThrow()
        expect(conversationRoot(harness).querySelector('.chat-window')).toBeTruthy()

        await harness.navigateByUrl(reopened)
        expect(() => { harness.detectChanges() }).not.toThrow()
        expect(conversationRoot(harness).querySelector('.chat-window')).toBeTruthy()
        expect(conversationRoot(harness).querySelector('.input-area')).toBeTruthy()
    })
})

function conversationRoot (harness: RouterTestingHarness): HTMLElement {
    return harness.fixture.nativeElement
}

async function finishChatRequests () {
    await Promise.resolve()
    const http = TestBed.inject(HttpTestingController)
    const pending = http.match(() => true)
    for (const req of pending) {
        if (req.request.url.includes('/rest/chat')) {
            req.error(new ProgressEvent('error'))
        } else {
            req.flush({ config: { application: {} } })
        }
    }
    await new Promise(resolve => setTimeout(resolve, 0))
}
