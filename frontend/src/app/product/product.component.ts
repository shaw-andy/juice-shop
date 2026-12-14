/*!
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { Component, inject, input, ChangeDetectionStrategy } from '@angular/core'
import { BasketService } from '../Services/basket.service'
import { ProductService } from '../Services/product.service'
import { SnackBarHelperService } from '../Services/snack-bar-helper.service'
import { Product, ProductTableEntry } from '../Models/product.model'
import { TranslateModule, TranslateService } from '@ngx-translate/core'
import { MatCardModule } from '@angular/material/card'
import { MatTooltip } from '@angular/material/tooltip'
import { MatButton } from '@angular/material/button'
import { MatIcon } from '@angular/material/icon'
import { ProductDetailsComponent } from '../product-details/product-details.component'
import { MatDialog } from '@angular/material/dialog'

@Component({
  changeDetection: ChangeDetectionStrategy.Eager,
  selector: 'app-product',
  imports: [TranslateModule, MatCardModule, MatTooltip, MatButton, MatIcon],
  templateUrl: './product.component.html',
  styleUrl: './product.component.scss'
})
export class ProductComponent {
  private readonly basketService = inject(BasketService)
  private readonly productService = inject(ProductService)
  private readonly translateService = inject(TranslateService)
  private readonly snackBarHelperService = inject(SnackBarHelperService)
  private readonly dialog = inject(MatDialog)


  item = input.required<ProductTableEntry>()
  isLoggedIn = input.required<boolean>()
  isDeluxe = input.required<boolean>()

  addToBasket(id?: number) {
    if (id == null) {
      return
    }

    if (!this.isLoggedIn()) {
      this.basketService.addToGuestBasket(id)
      this.productService.get(id).subscribe({
        next: (product) => {
          this.translateService
            .get('BASKET_ADD_PRODUCT', { product: product.name })
            .subscribe({
              next: (basketAddProduct) => {
                this.snackBarHelperService.open(
                  basketAddProduct,
                  'confirmBar'
                )
              },
              error: (translationId) => {
                this.snackBarHelperService.open(
                  translationId,
                  'confirmBar'
                )
              }
            })
        },
        error: (err) => {
          console.log(err)
        }
      })
      return
    }

    // The server adds to the quantity of an existing basket item, so concurrent clicks cannot overwrite each other
    this.basketService
      .save({
        ProductId: id,
        BasketId: sessionStorage.getItem('bid'),
        quantity: 1
      })
      .subscribe({
        next: (basketItem) => {
          const messageKey = basketItem.quantity > 1 ? 'BASKET_ADD_SAME_PRODUCT' : 'BASKET_ADD_PRODUCT'
          this.productService.get(basketItem.ProductId).subscribe({
            next: (product) => {
              this.translateService
                .get(messageKey, { product: product.name })
                .subscribe({
                  next: (basketAddProduct) => {
                    this.snackBarHelperService.open(
                      basketAddProduct,
                      'confirmBar'
                    )
                    this.basketService.updateNumberOfCartItems()
                  },
                  error: (translationId) => {
                    this.snackBarHelperService.open(
                      translationId,
                      'confirmBar'
                    )
                    this.basketService.updateNumberOfCartItems()
                  }
                })
            },
            error: (err) => {
              console.log(err)
            }
          })
        },
        error: (err) => {
          this.snackBarHelperService.open(err.error?.error, 'errorBar')
          console.log(err)
        }
      })
  }

  showDetail(product: Product) {
    this.dialog.open(ProductDetailsComponent, {
      width: '500px',
      height: 'max-content',
      data: {
        productData: product
      }
    })
  }
}
