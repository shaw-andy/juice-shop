/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { ActivatedRoute } from '@angular/router'
import { RouterTestingModule } from '@angular/router/testing'
import { TranslateModule } from '@ngx-translate/core'
import { of } from 'rxjs'
import { LoginGuard } from '../app.guard'
import { ChatService } from '../Services/chat.service'
import { ConfigurationService } from '../Services/configuration.service'
import { ConversationStorageService } from '../Services/conversation-storage.service'
import { UserService } from '../Services/user.service'
import { CookieService } from 'ngy-cookie'
import { ChatConversationComponent } from './chat-conversation/chat-conversation.component'
import { ChatWelcomeScreenComponent } from './chat-welcome-screen/chat-welcome-screen.component'

const ORDER_REPLY = 'Order c0de-transcript000001 includes TranscriptOnlyCrate totaling 19.41.'

function runErasurePageCleanup () {
    const html = readFileSync(resolve(process.cwd(), '../views/dataErasureResult.hbs'), 'utf8')
    const pattern = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi
    let ran = 0
    for (const match of html.matchAll(pattern)) {
        const attrs = match[1]
        const body = match[2]
        if (/\bsrc\s*=/.test(attrs)) continue
        if (/\btype\s*=\s*['"]module['"]/i.test(attrs)) continue
        if (body.trim() === '') continue
        const runner = new Function(body)
        runner()
        ran++
    }
    if (ran === 0) {
        throw new Error('data erasure page has no inline cleanup script')
    }
}

describe('chat transcript disclosure after account erasure', () => {
    let chatService: { streamMessages: ReturnType<typeof vi.fn> }
    let storage: ConversationStorageService

    beforeEach(() => {
        localStorage.clear()
        sessionStorage.clear()

        chatService = {
            streamMessages: vi.fn()
        }
        const configurationService = {
            getApplicationConfiguration: vi.fn().mockReturnValue(of({
                application: { chatBot: { name: 'Juicy', avatar: 'JuicyBot.png' } }
            }))
        }
        const userService = { whoAmI: vi.fn() }
        const loginGuard = { tokenDecode: vi.fn() }
        const cookieService = { get: vi.fn(), put: vi.fn() }

        TestBed.configureTestingModule({
            imports: [
                TranslateModule.forRoot(),
                RouterTestingModule,
                ChatConversationComponent,
                ChatWelcomeScreenComponent
            ],
            providers: [
                ConversationStorageService,
                { provide: ChatService, useValue: chatService },
                { provide: ConfigurationService, useValue: configurationService },
                { provide: UserService, useValue: userService },
                { provide: LoginGuard, useValue: loginGuard },
                { provide: CookieService, useValue: cookieService },
                {
                    provide: ActivatedRoute,
                    useValue: {
                        snapshot: {
                            params: { id: '1234567890_abcdefgh' },
                            queryParams: {}
                        }
                    }
                }
            ]
        })

        storage = TestBed.inject(ConversationStorageService)
    })

    async function persistOrderReply () {
        async function* orderReply () {
            yield { deltaContent: ORDER_REPLY }
        }
        chatService.streamMessages.mockReturnValue(orderReply())
        const fixture = TestBed.createComponent(ChatConversationComponent)
        fixture.detectChanges()
        await fixture.componentInstance.sendMessage('Where is order c0de-transcript000001?')
        return fixture
    }

    function welcomeTitles (fixture: ComponentFixture<ChatWelcomeScreenComponent>): string {
        return fixture.nativeElement.querySelector('.history-section')?.textContent ?? ''
    }

    it('drops the saved order transcript when the erasure confirmation page clears browser storage', async () => {
        await persistOrderReply()

        expect(localStorage.getItem('token')).toBeNull()
        const listed = TestBed.createComponent(ChatWelcomeScreenComponent)
        listed.detectChanges()
        expect(welcomeTitles(listed)).toContain('Where is order c0de-transcript000001?')

        const opened = TestBed.createComponent(ChatConversationComponent)
        opened.detectChanges()
        expect(opened.componentInstance.messages()[1].content).toContain('TranscriptOnlyCrate')
        expect(opened.componentInstance.messages()[1].content).toContain('19.41')

        localStorage.setItem('token', 'customer-session')
        sessionStorage.setItem('bid', '42')
        runErasurePageCleanup()

        expect(localStorage.getItem('token')).toBeNull()
        expect(sessionStorage.getItem('bid')).toBeNull()
        expect(storage.getAll()).toEqual([])

        const listedAfter = TestBed.createComponent(ChatWelcomeScreenComponent)
        listedAfter.detectChanges()
        expect(listedAfter.nativeElement.querySelector('.history-section')).toBeNull()

        const openedAfter = TestBed.createComponent(ChatConversationComponent)
        openedAfter.detectChanges()
        expect(openedAfter.componentInstance.messages()).toEqual([])
    })
})
