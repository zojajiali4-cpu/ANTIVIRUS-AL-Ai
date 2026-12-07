package com.antivirusalai

import ir.cafebazaar.poolakey.entity.PurchaseInfo
import ir.cafebazaar.poolakey.entity.PurchaseState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BazaarBillingManagerTest {
    private val products = mapOf(
        "alai_plus_monthly" to "monthly",
        "alai_plus_quarterly" to "quarterly",
        "alai_plus_annual" to "annual"
    )

    private fun purchase(productId: String, payload: String) = PurchaseInfo(
        orderId = "order-1",
        purchaseToken = "bazaar-purchase-token-123456789",
        payload = payload,
        packageName = "com.antivirusalai",
        purchaseState = PurchaseState.PURCHASED,
        purchaseTime = 1_800_000_000_000L,
        productId = productId,
        originalJson = "{}",
        dataSignature = ""
    )

    @Test fun resolvesNormalMonthlySkuDirectly() {
        val result = resolveExpectedBazaarProductId(
            purchase("alai_plus_monthly", "alai-plan-v1:monthly:nonce"),
            products
        )
        assertEquals("alai_plus_monthly", result)
    }

    @Test fun resolvesDifferentBazaarTrialSkuOnlyUsingSelectedPlanPayload() {
        val result = resolveExpectedBazaarProductId(
            purchase("bazaar_trial_alias", "alai-plan-v1:quarterly:nonce"),
            products
        )
        assertEquals("alai_plus_quarterly", result)
    }

    @Test fun rejectsUnknownBazaarSkuWithoutSelectedPlanPayload() {
        val result = resolveExpectedBazaarProductId(
            purchase("bazaar_trial_alias", "untrusted-payload"),
            products
        )
        assertNull(result)
    }

    @Test fun rejectsPayloadForPlanOutsideTheConfiguredCatalogue() {
        val result = resolveExpectedBazaarProductId(
            purchase("bazaar_trial_alias", "alai-plan-v1:family:nonce"),
            products
        )
        assertNull(result)
    }

    @Test fun recognizesTrialOnlyWhenBazaarConfirmsExactlyTwelveDays() {
        assertTrue(hasConfirmedTwelveDayTrial(true, true, 12))
    }

    @Test fun allowsPaidCheckoutWhenNoTwelveDayTrialIsAvailable() {
        assertTrue(canStartBazaarPlan(
            planReady = true,
            hasOffer = true,
            alreadyEntitled = false,
            loading = false
        ))
    }

    @Test fun refusesCheckoutWhenThePlanOrOfferIsUnavailable() {
        assertFalse(canStartBazaarPlan(false, true, false, false))
        assertFalse(canStartBazaarPlan(true, false, false, false))
    }

    @Test fun refusesDuplicateOrConcurrentCheckout() {
        assertFalse(canStartBazaarPlan(true, true, true, false))
        assertFalse(canStartBazaarPlan(true, true, false, true))
    }

    @Test fun rejectsTrialWhenEligibilityHasNotBeenChecked() {
        assertFalse(hasConfirmedTwelveDayTrial(false, true, 12))
    }

    @Test fun rejectsTrialWhenAccountIsNotEligible() {
        assertFalse(hasConfirmedTwelveDayTrial(true, false, 12))
    }

    @Test fun rejectsAnyTrialDurationOtherThanTwelveDays() {
        assertFalse(hasConfirmedTwelveDayTrial(true, true, 7))
        assertFalse(hasConfirmedTwelveDayTrial(true, true, 0))
        assertFalse(hasConfirmedTwelveDayTrial(true, true, 30))
    }
}
