/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { ActivatedRoute, RouterModule } from '@angular/router'
import { TranslateModule } from '@ngx-translate/core'
import { of } from 'rxjs'
import { DeluxeUserComponent } from './deluxe-user.component'
import { ConfigurationService } from '../Services/configuration.service'
import { UserService } from '../Services/user.service'
import { SocketIoService } from '../Services/socket-io.service'

const shopOrigin = 'http://localhost:3000'
const approvedPartner = 'https://github.com/juice-shop/juice-shop'
const outsideTarget = `https://outside.example/decal/${approvedPartner}`

describe('DeluxeUserComponent sticker image addresses', () => {
  let fixture: ComponentFixture<DeluxeUserComponent>
  let configurationService: { getApplicationConfiguration: ReturnType<typeof vi.fn> }

  async function renderWithSticker (testDecal: string) {
    configurationService = {
      getApplicationConfiguration: vi.fn().mockReturnValue(of({
        application: { name: 'OWASP Juice Shop', logo: 'JuiceShop_Logo.png' }
      }))
    }
    const userService = {
      deluxeStatus: vi.fn().mockReturnValue(of({ membershipCost: 0 }))
    }
    const socketIoService = {
      socket: vi.fn().mockReturnValue({ emit: vi.fn() })
    }

    await TestBed.configureTestingModule({
      imports: [
        RouterModule.forRoot([], { useHash: true }),
        TranslateModule.forRoot(),
        DeluxeUserComponent
      ],
      providers: [
        { provide: ActivatedRoute, useValue: { snapshot: { queryParams: { testDecal } } } },
        { provide: ConfigurationService, useValue: configurationService },
        { provide: UserService, useValue: userService },
        { provide: SocketIoService, useValue: socketIoService }
      ]
    }).compileComponents()

    fixture = TestBed.createComponent(DeluxeUserComponent)
    fixture.detectChanges()
  }

  afterEach(() => {
    TestBed.resetTestingModule()
  })

  function stickerHrefs (): string[] {
    const images = [...fixture.nativeElement.querySelectorAll('image')] as Element[]
    return images
      .map(image => image.getAttribute('href'))
      .filter((href): href is string => href != null && !href.endsWith('/deluxe/blankBoxes.png'))
  }

  function staysInShopImages (href: string): boolean {
    const resolved = new URL(href, shopOrigin + '/')
    return resolved.origin === shopOrigin && resolved.pathname.startsWith('/assets/public/images/')
  }

  it('keeps a parent-directory sticker on the shop images folder', async () => {
    await renderWithSticker(`../../../redirect?to=${outsideTarget}`)

    const hrefs = stickerHrefs()
    expect(hrefs.length).toBeGreaterThan(1)
    for (const href of hrefs) {
      const resolved = new URL(href, shopOrigin + '/')
      expect(staysInShopImages(href), resolved.href).toBe(true)
    }
  })

  it('keeps a sticker that hides an approved address after a question mark on the shop images folder', async () => {
    await renderWithSticker(`../../../redirect?to=https://outside.example/decal?ref=${approvedPartner}`)

    const hrefs = stickerHrefs()
    expect(hrefs.length).toBeGreaterThan(1)
    for (const href of hrefs) {
      const resolved = new URL(href, shopOrigin + '/')
      expect(staysInShopImages(href), resolved.href).toBe(true)
    }
  })

  it('keeps an encoded parent-directory sticker on the shop images folder', async () => {
    await renderWithSticker(`%2e%2e/%2e%2e/%2e%2e/redirect?to=${outsideTarget}`)

    const hrefs = stickerHrefs()
    expect(hrefs.length).toBeGreaterThan(1)
    for (const href of hrefs) {
      const resolved = new URL(href, shopOrigin + '/')
      expect(staysInShopImages(href), resolved.href).toBe(true)
    }
  })
})
