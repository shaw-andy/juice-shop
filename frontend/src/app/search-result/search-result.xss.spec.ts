/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { Component } from '@angular/core'
import { provideRouter, Router, RouterOutlet, withHashLocation } from '@angular/router'
import { TranslateModule } from '@ngx-translate/core'
import { of } from 'rxjs'
import { SearchResultComponent } from './search-result.component'
import { ProductService } from '../Services/product.service'
import { QuantityService } from '../Services/quantity.service'
import { SocketIoService } from '../Services/socket-io.service'
import { DeluxeGuard } from '../app.guard'

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe () {}
    unobserve () {}
    disconnect () {}
  } as unknown as typeof ResizeObserver
}

const IMG_MARKER = 'catalog-search-xss'
const FRAME_MARKER = 'catalog-search-xss-frame'

// Markup a catalog link can place in the q parameter. The heading must show this
// string as text. An image handler or an iframe document must not be created.
const SEARCH_MARKUP = `<img id="${IMG_MARKER}" src="x" onerror="window.__catalogSearchXssRead=true"><iframe id="${FRAME_MARKER}" srcdoc="<script>window.__catalogSearchXssRead=true</script>"></iframe>`

@Component({
  selector: 'app-search-xss-host',
  template: '<router-outlet></router-outlet>',
  imports: [RouterOutlet]
})
class SearchXssHostComponent {}

const catalogRoutes = [
  { path: 'search', component: SearchResultComponent },
  { path: 'hacking-instructor', component: SearchResultComponent },
  { path: '**', component: SearchResultComponent }
]

describe('SearchResultComponent search text', () => {
  let fixture: ComponentFixture<SearchXssHostComponent>

  async function openCatalog (hashPath: string) {
    window.localStorage.clear()
    window.localStorage.setItem('token', 'placeholder')
    delete (window as unknown as { __catalogSearchXssRead?: boolean }).__catalogSearchXssRead
    window.location.hash = hashPath.startsWith('#') ? hashPath : `#${hashPath}`

    TestBed.resetTestingModule()
    await TestBed.configureTestingModule({
      imports: [SearchXssHostComponent, TranslateModule.forRoot()],
      providers: [
        provideRouter(catalogRoutes, withHashLocation()),
        {
          provide: ProductService,
          useValue: {
            search: () => of([{ id: 1, name: 'Apple Juice', description: 'A juice', price: 1.99, deluxePrice: 1.99, image: 'apple_juice.jpg' }]),
            get: () => of({})
          }
        },
        { provide: QuantityService, useValue: { getAll: () => of([]) } },
        { provide: SocketIoService, useValue: { socket: () => ({ emit () {}, on () {} }) } },
        { provide: DeluxeGuard, useValue: { isDeluxe: () => false } }
      ]
    }).compileComponents()

    fixture = TestBed.createComponent(SearchXssHostComponent)
    fixture.detectChanges()
    const router = TestBed.inject(Router)
    const internalUrl = hashPath.replace(/^#/, '')
    if (router.url.split('?')[0] !== internalUrl.split('?')[0] || !router.url.includes('q=')) {
      await router.navigateByUrl(internalUrl)
    }
    fixture.detectChanges()
    await fixture.whenStable()
    fixture.detectChanges()
  }

  function searchHeading (): HTMLElement | null {
    return fixture.nativeElement.querySelector('#searchValue')
  }

  afterEach(() => {
    fixture?.destroy()
    window.localStorage.clear()
  })

  it.each([
    ['/search', 'search route'],
    ['/hacking-instructor', 'hacking-instructor route'],
    ['/not-a-catalog-page', 'wildcard catalog route']
  ])('shows an encoded q value as text on the %s', async (path) => {
    const hashPath = `${path}?q=${encodeURIComponent(SEARCH_MARKUP)}`
    await openCatalog(hashPath)

    const heading = searchHeading()
    expect(heading).toBeTruthy()
    expect(heading!.querySelector('img, iframe, script')).toBeNull()
    expect(heading!.textContent).toBe(SEARCH_MARKUP)
    expect((window as unknown as { __catalogSearchXssRead?: boolean }).__catalogSearchXssRead).toBeUndefined()
  })

  it('shows a raw q value from the hash as text on the search route', async () => {
    await openCatalog(`/search?q=${SEARCH_MARKUP}`)

    const heading = searchHeading()
    expect(heading).toBeTruthy()
    expect(heading!.querySelector(`#${IMG_MARKER}, #${FRAME_MARKER}`)).toBeNull()
    expect(heading!.textContent).toBe(SEARCH_MARKUP)
  })

  it('shows a trimmed q value as text and does not treat the trimmed markup as HTML', async () => {
    const padded = `  ${SEARCH_MARKUP}  `
    await openCatalog(`/search?q=${encodeURIComponent(padded)}`)

    const heading = searchHeading()
    expect(heading).toBeTruthy()
    expect(heading!.querySelector('img, iframe, script')).toBeNull()
    expect(heading!.textContent).toBe(SEARCH_MARKUP)
  })

  it('still shows an ordinary search term', async () => {
    await openCatalog('/search?q=apple')

    const heading = searchHeading()
    expect(heading).toBeTruthy()
    expect(heading!.textContent).toBe('apple')
    expect(heading!.querySelector('img, iframe, script')).toBeNull()
  })
})
