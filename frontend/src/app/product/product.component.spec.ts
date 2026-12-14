/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { TranslateModule, TranslateService } from '@ngx-translate/core'
import { MatDialog } from '@angular/material/dialog'
import { of, throwError } from 'rxjs'
import { provideZoneChangeDetection } from '@angular/core'

import { ProductComponent } from './product.component'
import { ProductDetailsComponent } from '../product-details/product-details.component'
import { type Product, type ProductTableEntry } from '../Models/product.model'
import { ProductService } from '../Services/product.service'
import { BasketService } from '../Services/basket.service'
import { SnackBarHelperService } from '../Services/snack-bar-helper.service'

describe('ProductComponent', () => {
    let component: ProductComponent
    let fixture: ComponentFixture<ProductComponent>
    let productService: any
    let basketService: any
    let translateService: TranslateService
    let translateServiceGetSpy: any
    let dialog: any
    let snackBarHelper: any

    const testProduct: ProductTableEntry = {
        id: 1,
        name: 'Apple Juice',
        description: 'test product',
        image: 'apple_juice.jpg',
        price: 1.99,
        deluxePrice: 1.99,
        quantity: 5
    }

    beforeEach(async () => {
        dialog = {
            open: vi.fn().mockName("MatDialog.open")
        }
        productService = {
            search: vi.fn().mockName("ProductService.search"),
            get: vi.fn().mockName("ProductService.get")
        }
        productService.search.mockReturnValue(of([]))
        productService.get.mockReturnValue(of({ name: 'test' } as any))
        basketService = {
            find: vi.fn().mockName("BasketService.find"),
            get: vi.fn().mockName("BasketService.get"),
            put: vi.fn().mockName("BasketService.put"),
            save: vi.fn().mockName("BasketService.save"),
            updateNumberOfCartItems: vi.fn().mockName("BasketService.updateNumberOfCartItems")
        }
        basketService.find.mockReturnValue(of({ Products: [] } as any))
        basketService.get.mockReturnValue(of({ id: 1, quantity: 1 } as any))
        basketService.put.mockReturnValue(of({ ProductId: 1 } as any))
        basketService.save.mockReturnValue(of({ ProductId: 1, quantity: 1 } as any))
        snackBarHelper = {
            open: vi.fn().mockName("SnackBarHelperService.open")
        }

        await TestBed.configureTestingModule({
            imports: [TranslateModule.forRoot(), ProductComponent],
            providers: [
                { provide: MatDialog, useValue: dialog },
                { provide: ProductService, useValue: productService },
                { provide: BasketService, useValue: basketService },
                { provide: SnackBarHelperService, useValue: snackBarHelper },
                provideZoneChangeDetection(),
            ]
        })
            .compileComponents()

        translateService = TestBed.inject(TranslateService)
        translateServiceGetSpy = vi.spyOn(translateService, 'get').mockReturnValue(of('ok'))

        fixture = TestBed.createComponent(ProductComponent)
        component = fixture.componentInstance
        fixture.componentRef.setInput('item', testProduct)
        fixture.componentRef.setInput('isLoggedIn', true)
        fixture.componentRef.setInput('isDeluxe', false)
        fixture.detectChanges()
    })

    it('should open a modal dialog with product details', () => {
        component.showDetail({ id: 42 } as Product)
        expect(dialog.open).toHaveBeenCalledWith(ProductDetailsComponent, {
            width: '500px',
            height: 'max-content',
            data: {
                productData: { id: 42 }
            }
        })
    })

    it('should add new product to basket', () => {
        basketService.save.mockReturnValue(of({ ProductId: 1, quantity: 1 }))
        productService.get.mockReturnValue(of({ name: 'Cherry Juice' }))
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(1)
        expect(basketService.save).toHaveBeenCalledWith({ ProductId: 1, BasketId: '4711', quantity: 1 })
        expect(productService.get).toHaveBeenCalledWith(1)
        expect(translateServiceGetSpy).toHaveBeenCalledWith('BASKET_ADD_PRODUCT', { product: 'Cherry Juice' })
        expect(basketService.updateNumberOfCartItems).toHaveBeenCalled()
    })

    it('should translate BASKET_ADD_PRODUCT message', () => {
        basketService.save.mockReturnValue(of({ ProductId: 1, quantity: 1 }))
        productService.get.mockReturnValue(of({ name: 'Cherry Juice' }))
        translateServiceGetSpy.mockReturnValue(of('Translation of BASKET_ADD_PRODUCT'))
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(1)
        expect(snackBarHelper.open).toHaveBeenCalledWith('Translation of BASKET_ADD_PRODUCT', 'confirmBar')
    })

    it('should add same product to basket again via POST instead of overwriting the quantity via PUT', () => {
        basketService.save.mockReturnValue(of({ id: 42, ProductId: 2, quantity: 6 }))
        productService.get.mockReturnValue(of({ name: 'Tomato Juice' }))
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(2)
        expect(basketService.save).toHaveBeenCalledWith({ ProductId: 2, BasketId: '4711', quantity: 1 })
        expect(basketService.find).not.toHaveBeenCalled()
        expect(basketService.get).not.toHaveBeenCalled()
        expect(basketService.put).not.toHaveBeenCalled()
        expect(translateServiceGetSpy).toHaveBeenCalledWith('BASKET_ADD_SAME_PRODUCT', { product: 'Tomato Juice' })
        expect(basketService.updateNumberOfCartItems).toHaveBeenCalled()
    })

    it('should translate BASKET_ADD_SAME_PRODUCT message', () => {
        basketService.save.mockReturnValue(of({ id: 42, ProductId: 2, quantity: 6 }))
        productService.get.mockReturnValue(of({ name: 'Tomato Juice' }))
        translateServiceGetSpy.mockReturnValue(of('Translation of BASKET_ADD_SAME_PRODUCT'))
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(2)
        expect(snackBarHelper.open).toHaveBeenCalledWith('Translation of BASKET_ADD_SAME_PRODUCT', 'confirmBar')
    })

    it('should fall back to the translation id when translation fails', () => {
        translateServiceGetSpy.mockReturnValue(throwError(() => 'BASKET_ADD_PRODUCT'))
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(1)
        expect(snackBarHelper.open).toHaveBeenCalledWith('BASKET_ADD_PRODUCT', 'confirmBar')
        expect(basketService.updateNumberOfCartItems).toHaveBeenCalled()
    })

    it('should not add anything to basket without a product id', () => {
        sessionStorage.setItem('bid', '815')
        component.addToBasket(undefined)
        expect(basketService.save).not.toHaveBeenCalled()
        expect(snackBarHelper.open).not.toHaveBeenCalled()
    })

    it('should show the error message returned when adding to basket fails', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        basketService.save.mockReturnValue(throwError(() => ({ error: { error: 'You can order only up to 5 items of this product.' } })))
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(1)
        expect(snackBarHelper.open).toHaveBeenCalledWith('You can order only up to 5 items of this product.', 'errorBar')
        expect(basketService.updateNumberOfCartItems).not.toHaveBeenCalled()
    })

    it('should log errors creating new basket item directly to browser console', () => {
        basketService.save.mockReturnValue(throwError(() => 'Error'))
        console.log = vi.fn()
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(2)
        expect(snackBarHelper.open).toHaveBeenCalled()
        expect(console.log).toHaveBeenCalledWith('Error')
    })

    it('should not add anything on error retrieving product after creating new basket item', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        productService.get.mockReturnValue(throwError(() => 'Error'))
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(2)
        expect(snackBarHelper.open).not.toHaveBeenCalled()
    })

    it('should log errors retrieving product after creating new basket item directly to browser console', () => {
        productService.get.mockReturnValue(throwError(() => 'Error'))
        console.log = vi.fn()
        sessionStorage.setItem('bid', '4711')
        component.addToBasket(2)
        expect(console.log).toHaveBeenCalledWith('Error')
    })

    describe('guest basket (logged out)', () => {
        beforeEach(() => {
            fixture.componentRef.setInput('isLoggedIn', false)
            fixture.detectChanges()
            basketService.addToGuestBasket = vi.fn().mockName('BasketService.addToGuestBasket')
        })

        it('should add the product to the guest basket and show a translated confirmation message', () => {
            productService.get.mockReturnValue(of({ name: 'Cherry Juice' }))
            translateServiceGetSpy.mockReturnValue(of('Translation of BASKET_ADD_PRODUCT'))
            component.addToBasket(1)
            expect(basketService.addToGuestBasket).toHaveBeenCalledWith(1)
            expect(translateServiceGetSpy).toHaveBeenCalledWith('BASKET_ADD_PRODUCT', { product: 'Cherry Juice' })
            expect(snackBarHelper.open).toHaveBeenCalledWith('Translation of BASKET_ADD_PRODUCT', 'confirmBar')
        })

        it('should fall back to the translation id when translation fails for the guest basket message', () => {
            productService.get.mockReturnValue(of({ name: 'Cherry Juice' }))
            translateServiceGetSpy.mockReturnValue(throwError(() => 'BASKET_ADD_PRODUCT'))
            component.addToBasket(1)
            expect(snackBarHelper.open).toHaveBeenCalledWith('BASKET_ADD_PRODUCT', 'confirmBar')
        })

        it('should log errors from the product lookup when adding to the guest basket', () => {
            productService.get.mockReturnValue(throwError(() => 'Error'))
            console.log = vi.fn()
            component.addToBasket(1)
            expect(console.log).toHaveBeenCalledWith('Error')
        })

        it('should not do anything when called without a product id', () => {
            component.addToBasket(undefined)
            expect(basketService.addToGuestBasket).not.toHaveBeenCalled()
            expect(basketService.save).not.toHaveBeenCalled()
        })
    })

    describe('template rendering', () => {
        it('should render the product name, image and add-to-basket button', () => {
            const compiled: HTMLElement = fixture.nativeElement
            expect(compiled.querySelector('.name')?.textContent).toContain('Apple Juice')
            const img = compiled.querySelector('img.img-thumbnail') as HTMLImageElement
            expect(img).toBeTruthy()
            expect(img.getAttribute('src')).toContain('apple_juice.jpg')
            expect(compiled.querySelector('button.btn-basket')).toBeTruthy()
        })

        it('should render the price and call addToBasket when the basket button is clicked', () => {
            const compiled: HTMLElement = fixture.nativeElement
            expect(compiled.querySelector('.price')?.textContent).toContain('1.99')
            const spy = vi.spyOn(component, 'addToBasket').mockImplementation(() => { })
            const button = compiled.querySelector('button.btn-basket') as HTMLButtonElement
            button.click()
            expect(spy).toHaveBeenCalledWith(1)
        })

        it('should render the low-stock ribbon when quantity is between 1 and 5', () => {
            fixture.componentRef.setInput('item', { ...testProduct, quantity: 3 })
            fixture.detectChanges()
            const compiled: HTMLElement = fixture.nativeElement
            expect(compiled.querySelector('aside.ribbon')).toBeTruthy()
            expect(compiled.querySelector('aside.ribbon-sold')).toBeNull()
        })

        it('should render the sold-out ribbon when quantity is zero or less', () => {
            fixture.componentRef.setInput('item', { ...testProduct, quantity: 0 })
            fixture.detectChanges()
            const compiled: HTMLElement = fixture.nativeElement
            expect(compiled.querySelector('aside.ribbon-sold')).toBeTruthy()
        })
    })
})
