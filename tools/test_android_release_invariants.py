import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "app" / "src" / "main" / "res"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class AndroidReleaseInvariantTests(unittest.TestCase):
    def test_launcher_icon_is_declared_and_resolvable(self):
        manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
        application = manifest.find("application")
        self.assertIsNotNone(application, "AndroidManifest.xml must declare an application")

        self.assertEqual("@mipmap/ic_launcher", application.get(ANDROID_NS + "icon"))
        self.assertEqual("@mipmap/ic_launcher", application.get(ANDROID_NS + "roundIcon"))

        launcher_activity_found = False
        for activity in application.findall("activity"):
            for intent_filter in activity.findall("intent-filter"):
                actions = {node.get(ANDROID_NS + "name") for node in intent_filter.findall("action")}
                categories = {node.get(ANDROID_NS + "name") for node in intent_filter.findall("category")}
                if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
                    launcher_activity_found = True
        self.assertTrue(launcher_activity_found, "The app must retain a MAIN/LAUNCHER activity")

        adaptive_path = RES / "mipmap-anydpi-v26" / "ic_launcher.xml"
        fallback_path = RES / "mipmap-anydpi" / "ic_launcher.xml"
        foreground_path = RES / "drawable" / "launcher_icon_foreground.xml"
        legacy_path = RES / "drawable" / "launcher_icon_legacy.xml"
        artwork_path = RES / "drawable" / "guardian_robot.webp"
        colors_path = RES / "values" / "launcher_colors.xml"

        for path in (adaptive_path, fallback_path, foreground_path, legacy_path, artwork_path, colors_path):
            with self.subTest(path=str(path)):
                self.assertTrue(path.is_file(), f"Required launcher asset is missing: {path.relative_to(ROOT)}")
                self.assertGreater(path.stat().st_size, 0, f"Launcher asset is empty: {path.relative_to(ROOT)}")

        adaptive = ET.parse(adaptive_path).getroot()
        self.assertTrue(adaptive.tag.endswith("adaptive-icon"))
        self.assertEqual("@drawable/launcher_icon_foreground", adaptive.find("foreground").get(ANDROID_NS + "drawable"))
        self.assertEqual("@color/launcher_icon_background", adaptive.find("background").get(ANDROID_NS + "drawable"))

        fallback = ET.parse(fallback_path).getroot()
        fallback_refs = {node.get(ANDROID_NS + "drawable") for node in fallback.findall("item")}
        self.assertIn("@drawable/launcher_icon_foreground", fallback_refs)
        self.assertIn("@color/launcher_icon_background", fallback_refs)

        foreground = ET.parse(foreground_path).getroot()
        self.assertEqual("@drawable/guardian_robot", foreground.get(ANDROID_NS + "drawable"))

        legacy = ET.parse(legacy_path).getroot()
        legacy_refs = {node.get(ANDROID_NS + "drawable") for node in legacy.findall("item")}
        self.assertIn("@drawable/launcher_icon_foreground", legacy_refs)
        self.assertIn("@color/launcher_icon_background", legacy_refs)


    def test_guardian_launcher_artwork_matches_reviewed_asset(self):
        relative = "app/src/main/res/drawable/guardian_robot.webp"
        expected_git_blob = "ee4b5c05bbdb3bc8d7fa245c21398556d943ff6c"
        result = subprocess.run(
            ["git", "rev-parse", f"HEAD:{relative}"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            expected_git_blob,
            result.stdout.strip(),
            "Guardian launcher artwork changed. Only update this pin with an explicitly reviewed icon replacement.",
        )

    def test_core_scanner_and_protection_components_are_present(self):
        required = (
            "app/src/main/java/com/antivirusalai/AntivirusApplication.kt",
            "app/src/main/java/com/antivirusalai/ProtectionService.kt",
            "app/src/main/java/com/antivirusalai/engine/DeviceScanEngine.kt",
            "app/src/main/java/com/antivirusalai/engine/ScanEngine.kt",
            "app/src/main/java/com/antivirusalai/engine/ScanReportStore.kt",
            "app/src/main/java/com/antivirusalai/engine/FormatStaticAnalyzer.kt",
            "app/src/main/java/com/antivirusalai/engine/OnDeviceMlScorer.kt",
            "app/src/main/java/com/antivirusalai/remediation/QuarantineVault.kt",
            "app/src/main/java/com/antivirusalai/intel/ThreatFeedRuntime.kt",
        )
        for relative in required:
            with self.subTest(path=relative):
                self.assertTrue((ROOT / relative).is_file(), f"Core product component is missing: {relative}")

    def test_store_vault_and_consent_based_cloud_lookup_stay_wired(self):
        app_source = (ROOT / "app/src/main/java/com/antivirusalai/AntivirusApp.kt").read_text(encoding="utf-8")
        self.assertIn('STORE("store")', app_source)
        self.assertIn('VAULT("vault")', app_source)
        self.assertIn("CloudHashReputationCard(", app_source)
        self.assertIn("billingState = bazaarBillingState", app_source)
        self.assertIn("onPurchase = { sku -> bazaarBillingManager?.purchase(sku) }", app_source)
        self.assertIn("onRestore = { bazaarBillingManager?.restorePurchases() }", app_source)
        self.assertIn("premiumAccess = bazaarBillingState.entitled", app_source)
        self.assertIn("cloudAccessToken = bazaarBillingState.cloudAccessToken", app_source)
        self.assertIn("checkoutReady = billingState.checkoutReady", app_source)
        self.assertNotIn("PRO FAMILY", app_source)
        self.assertNotIn("LIFETIME OFFLINE", app_source)

        self.assertTrue((ROOT / "app/src/main/java/com/antivirusalai/CloudThreatApi.kt").is_file())
        self.assertTrue((ROOT / "app/src/main/java/com/antivirusalai/CloudHashReputationCard.kt").is_file())
        billing = (ROOT / "app/src/main/java/com/antivirusalai/BazaarBillingManager.kt").read_text(encoding="utf-8")
        billing_api = (ROOT / "app/src/main/java/com/antivirusalai/BazaarBillingApi.kt").read_text(encoding="utf-8")
        self.assertIn("PaymentConfiguration(", billing)
        self.assertIn("SecurityCheck.Disable", billing)
        self.assertIn("payment.subscribeProduct(", billing)
        self.assertIn("payment.getSubscribedProducts", billing)
        self.assertIn("checkTrialSubscription", billing)
        self.assertIn("BazaarBillingApi.verifySubscription(", billing)
        self.assertIn("cloudAccessToken", billing_api)
        self.assertIn("ALAI_BAZAAR_MONTHLY_SKU", billing_api)
        self.assertIn("ALAI_BAZAAR_ANNUAL_SKU", billing_api)
        card = (ROOT / "app/src/main/java/com/antivirusalai/CloudHashReputationCard.kt").read_text(encoding="utf-8")
        self.assertIn("if (!premiumAccess || accessToken == null)", card)
        self.assertIn("CloudThreatApi.checkSha256(digest, accessToken)", card)
        cloud_api = (ROOT / "app/src/main/java/com/antivirusalai/CloudThreatApi.kt").read_text(encoding="utf-8")
        cloud_hash_client = cloud_api.split("fun checkSha256(", 1)[1]
        self.assertIn('setRequestProperty("Authorization", "Bearer " + accessToken)', cloud_hash_client)
        self.assertTrue((ROOT / "cloud-api/migrations/0001_bazaar_billing.sql").is_file())
        self.assertTrue((ROOT / "cloud-api/src/index.js").is_file())
        self.assertTrue((ROOT / "cloud-api/test/worker.test.js").is_file())


    def test_storage_cleaner_is_present_and_reachable_from_security_tools(self):
        app_source = (ROOT / "app/src/main/java/com/antivirusalai/AntivirusApp.kt").read_text(encoding="utf-8")
        cleaner = (ROOT / "app/src/main/java/com/antivirusalai/CleanerScreen.kt").read_text(encoding="utf-8")
        policy = (ROOT / "app/src/main/java/com/antivirusalai/CleanerPolicy.kt").read_text(encoding="utf-8")

        self.assertIn('CLEANER("cleaner")', app_source)
        self.assertIn("MainTab.CLEANER.key -> CleanerScreen(", app_source)
        self.assertIn("onOpenCleaner = { activeTab = MainTab.CLEANER.key }", app_source)
        self.assertIn('title = tr(fa, "پاک‌سازی حافظه", "Storage Cleaner")', app_source)
        self.assertIn("Every deletion is an explicit user choice", cleaner)
        self.assertIn("showDeleteConfirmation", cleaner)
        self.assertIn("CleanerPolicy.isWithinRoot", cleaner)
        self.assertIn("CleanerPolicy.isProtectedRelativePath", cleaner)
        self.assertIn('!segments[1].equals("media", ignoreCase = true)', policy)
        self.assertIn("Android/data", policy)
        self.assertIn("candidatePath.startsWith(rootPath + File.separator)", policy)
        self.assertIn("QuarantineVault.restoreTo(context.applicationContext, entry.id, destination)", app_source)
        self.assertIn('restoreLauncher.launch("restored-" + entry.id.take(8) + ".bin")', app_source)

    def test_scanner_uses_bounded_streaming_batch_context_and_exact_coverage(self):
        scan = (ROOT / "app/src/main/java/com/antivirusalai/engine/ScanEngine.kt").read_text(encoding="utf-8")
        device = (ROOT / "app/src/main/java/com/antivirusalai/engine/DeviceScanEngine.kt").read_text(encoding="utf-8")
        folder = (ROOT / "app/src/main/java/com/antivirusalai/engine/FolderScanEngine.kt").read_text(encoding="utf-8")
        limits = (ROOT / "app/src/main/java/com/antivirusalai/engine/ScanLimits.kt").read_text(encoding="utf-8")
        self.assertIn("ByteArray(64 * 1024)", scan)
        self.assertIn("captureByMetadata", scan)
        self.assertIn("prepareBatchContext", scan)
        self.assertIn("persistUnknownCase: Boolean = true", scan)
        self.assertIn("ScanVerdictPolicy.canDeclareNoKnownIndicator", scan)
        self.assertIn("ScanEngine.prepareBatchContext(context.applicationContext)", device)
        self.assertIn("batchContext = batchContext", device)
        self.assertIn("QuickScanPolicy.shouldVisitDirectory", device)
        self.assertIn("UnknownFileInvestigationStore.recordBatch", device)
        self.assertIn("ScanCoverageAccumulator", folder)
        self.assertIn("val inventoryComplete: Boolean", folder)
        self.assertIn("inventoryComplete && skippedFiles == 0 && scanCoveragePercent == 100", folder)
        self.assertIn("inventoryComplete", device)
        self.assertIn("QUICK_FILE_LIMIT = 1_500", limits)
        self.assertIn("QUICK_TOTAL_BYTES = 512L * 1024L * 1024L", limits)

    def test_signed_feed_clients_use_the_active_repository_origin(self):
        hash_feed = (ROOT / "app/src/main/java/com/antivirusalai/intel/ThreatFeedRuntime.kt").read_text(encoding="utf-8")
        content_feed = (ROOT / "app/src/main/java/com/antivirusalai/intel/ContentRuleBundle.kt").read_text(encoding="utf-8")
        for source in (hash_feed, content_feed):
            self.assertIn("zojajiali4-cpu/ANTIVIRUS-AL-Ai/security-feed/", source)
            self.assertNotIn("karafarin12800-del/ANTIVIRUS-AL-Ai/security-feed/", source)
        coverage = (ROOT / "docs/SCANNING_COVERAGE.md").read_text(encoding="utf-8")
        self.assertIn("zojajiali4-cpu/ANTIVIRUS-AL-Ai/security-feed/", coverage)
        self.assertNotIn("karafarin12800-del/ANTIVIRUS-AL-Ai/security-feed/", coverage)

    def test_offline_url_inspection_stays_local_and_visible(self):
        app_source = (ROOT / "app/src/main/java/com/antivirusalai/AntivirusApp.kt").read_text(encoding="utf-8")
        analyzer = (ROOT / "app/src/main/java/com/antivirusalai/security/UrlRiskAnalyzer.kt").read_text(encoding="utf-8")
        card = (ROOT / "app/src/main/java/com/antivirusalai/LocalUrlRiskCard.kt").read_text(encoding="utf-8")

        self.assertIn("LocalUrlRiskCard(fa = fa)", app_source)
        self.assertIn("UrlRiskAnalyzer.analyze(address)", card)
        self.assertIn("never opens, resolves, or contacts the supplied URL", analyzer)
        self.assertIn("not a phishing verdict", analyzer)

if __name__ == "__main__":
    unittest.main()
