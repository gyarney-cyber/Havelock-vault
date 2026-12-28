#!/usr/bin/env python3
"""Write a minimal Xcode project for the native iOS app."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT / "HavelockVault.xcodeproj"
PROJECT.mkdir(exist_ok=True)

PBX = r"""// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {

/* Begin PBXBuildFile section */
		A10000000000000000000001 /* HavelockVaultApp.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000001 /* HavelockVaultApp.swift */; };
		A10000000000000000000002 /* ContentView.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000002 /* ContentView.swift */; };
		A10000000000000000000003 /* VaultModel.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000003 /* VaultModel.swift */; };
		A10000000000000000000004 /* HV1.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000004 /* HV1.swift */; };
		A10000000000000000000005 /* DeviceCrypto.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000005 /* DeviceCrypto.swift */; };
		A10000000000000000000006 /* DeviceStore.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000006 /* DeviceStore.swift */; };
		A10000000000000000000007 /* APIClient.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000007 /* APIClient.swift */; };
		A10000000000000000000015 /* BiometricGate.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000015 /* BiometricGate.swift */; };
		A10000000000000000000016 /* Clipboard.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000016 /* Clipboard.swift */; };
		A10000000000000000000017 /* QRScanner.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000017 /* QRScanner.swift */; };
		A10000000000000000000018 /* VaultCache.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000018 /* VaultCache.swift */; };
		A10000000000000000000019 /* TOTP.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000019 /* TOTP.swift */; };
		A1000000000000000000001B /* Brand.swift in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000001B /* Brand.swift */; };
		A10000000000000000000020 /* CredentialProviderViewController.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000020 /* CredentialProviderViewController.swift */; };
		A10000000000000000000021 /* HV1.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000004 /* HV1.swift */; };
		A10000000000000000000022 /* VaultCache.swift in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000018 /* VaultCache.swift */; };
		A10000000000000000000023 /* argon2.c in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000009 /* argon2.c */; };
		A10000000000000000000024 /* core.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000A /* core.c */; };
		A10000000000000000000025 /* encoding.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000B /* encoding.c */; };
		A10000000000000000000026 /* thread.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000C /* thread.c */; };
		A10000000000000000000027 /* ref.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000D /* ref.c */; };
		A10000000000000000000028 /* blake2b.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000E /* blake2b.c */; };
		A10000000000000000000029 /* AutoFill.appex in Embed Foundation Extensions */ = {isa = PBXBuildFile; fileRef = A2000000000000000000002A /* AutoFill.appex */; settings = {ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };
		A10000000000000000000008 /* Assets.xcassets in Resources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000008 /* Assets.xcassets */; };
		A10000000000000000000009 /* argon2.c in Sources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000009 /* argon2.c */; };
		A1000000000000000000000A /* core.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000A /* core.c */; };
		A1000000000000000000000B /* encoding.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000B /* encoding.c */; };
		A1000000000000000000000C /* thread.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000C /* thread.c */; };
		A1000000000000000000000D /* ref.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000D /* ref.c */; };
		A1000000000000000000000E /* blake2b.c in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000E /* blake2b.c */; };
		A1000000000000000000000F /* HV1VectorTests.swift in Sources */ = {isa = PBXBuildFile; fileRef = A2000000000000000000000F /* HV1VectorTests.swift */; };
		A10000000000000000000010 /* test-vectors.json in Resources */ = {isa = PBXBuildFile; fileRef = A20000000000000000000010 /* test-vectors.json */; };
/* End PBXBuildFile section */

/* Begin PBXContainerItemProxy section */
		A30000000000000000000001 /* PBXContainerItemProxy */ = {
			isa = PBXContainerItemProxy;
			containerPortal = A40000000000000000000001 /* Project object */;
			proxyType = 1;
			remoteGlobalIDString = A50000000000000000000001;
			remoteInfo = HavelockVault;
		};
/* End PBXContainerItemProxy section */

/* Begin PBXFileReference section */
		A20000000000000000000001 /* HavelockVaultApp.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HavelockVaultApp.swift; sourceTree = "<group>"; };
		A20000000000000000000002 /* ContentView.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ContentView.swift; sourceTree = "<group>"; };
		A20000000000000000000003 /* VaultModel.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = VaultModel.swift; sourceTree = "<group>"; };
		A20000000000000000000004 /* HV1.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HV1.swift; sourceTree = "<group>"; };
		A20000000000000000000005 /* DeviceCrypto.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = DeviceCrypto.swift; sourceTree = "<group>"; };
		A20000000000000000000006 /* DeviceStore.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = DeviceStore.swift; sourceTree = "<group>"; };
		A20000000000000000000007 /* APIClient.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = APIClient.swift; sourceTree = "<group>"; };
		A20000000000000000000015 /* BiometricGate.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = BiometricGate.swift; sourceTree = "<group>"; };
		A20000000000000000000016 /* Clipboard.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Clipboard.swift; sourceTree = "<group>"; };
		A20000000000000000000017 /* QRScanner.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = QRScanner.swift; sourceTree = "<group>"; };
		A20000000000000000000018 /* VaultCache.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = VaultCache.swift; sourceTree = "<group>"; };
		A20000000000000000000019 /* TOTP.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = TOTP.swift; sourceTree = "<group>"; };
		A2000000000000000000001B /* Brand.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Brand.swift; sourceTree = "<group>"; };
		A2000000000000000000001A /* HavelockVault.entitlements */ = {isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; path = HavelockVault.entitlements; sourceTree = "<group>"; };
		A20000000000000000000020 /* CredentialProviderViewController.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = CredentialProviderViewController.swift; sourceTree = "<group>"; };
		A2000000000000000000002A /* AutoFill.appex */ = {isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = AutoFill.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		A2000000000000000000002B /* Info.plist */ = {isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Info.plist; sourceTree = "<group>"; };
		A2000000000000000000002C /* AutoFill.entitlements */ = {isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; path = AutoFill.entitlements; sourceTree = "<group>"; };
		A2000000000000000000002D /* AutoFill-Bridging-Header.h */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = "AutoFill-Bridging-Header.h"; sourceTree = "<group>"; };
		A20000000000000000000008 /* Assets.xcassets */ = {isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = Assets.xcassets; sourceTree = "<group>"; };
		A20000000000000000000009 /* argon2.c */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; name = argon2.c; path = Vendor/argon2/src/argon2.c; sourceTree = "<group>"; };
		A2000000000000000000000A /* core.c */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; name = core.c; path = Vendor/argon2/src/core.c; sourceTree = "<group>"; };
		A2000000000000000000000B /* encoding.c */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; name = encoding.c; path = Vendor/argon2/src/encoding.c; sourceTree = "<group>"; };
		A2000000000000000000000C /* thread.c */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; name = thread.c; path = Vendor/argon2/src/thread.c; sourceTree = "<group>"; };
		A2000000000000000000000D /* ref.c */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; name = ref.c; path = Vendor/argon2/src/ref.c; sourceTree = "<group>"; };
		A2000000000000000000000E /* blake2b.c */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; name = blake2b.c; path = Vendor/argon2/src/blake2/blake2b.c; sourceTree = "<group>"; };
		A2000000000000000000000F /* HV1VectorTests.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HV1VectorTests.swift; sourceTree = "<group>"; };
		A20000000000000000000010 /* test-vectors.json */ = {isa = PBXFileReference; lastKnownFileType = text.json; path = "test-vectors.json"; sourceTree = "<group>"; };
		A20000000000000000000011 /* HavelockVault.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = HavelockVault.app; sourceTree = BUILT_PRODUCTS_DIR; };
		A20000000000000000000012 /* HavelockVaultTests.xctest */ = {isa = PBXFileReference; explicitFileType = wrapper.cfbundle; includeInIndex = 0; path = HavelockVaultTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; };
		A20000000000000000000013 /* Info.plist */ = {isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Info.plist; sourceTree = "<group>"; };
		A20000000000000000000014 /* HavelockVault-Bridging-Header.h */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = "HavelockVault-Bridging-Header.h"; sourceTree = "<group>"; };
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
		A60000000000000000000001 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		A60000000000000000000002 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
		A70000000000000000000001 = {
			isa = PBXGroup;
			children = (
				A70000000000000000000002 /* HavelockVault */,
				A70000000000000000000003 /* HavelockVaultTests */,
				A70000000000000000000005 /* AutoFill */,
				A70000000000000000000004 /* Products */,
			);
			sourceTree = "<group>";
		};
		A70000000000000000000002 /* HavelockVault */ = {
			isa = PBXGroup;
			children = (
				A20000000000000000000001 /* HavelockVaultApp.swift */,
				A20000000000000000000002 /* ContentView.swift */,
				A20000000000000000000003 /* VaultModel.swift */,
				A20000000000000000000004 /* HV1.swift */,
				A20000000000000000000005 /* DeviceCrypto.swift */,
				A20000000000000000000006 /* DeviceStore.swift */,
				A20000000000000000000007 /* APIClient.swift */,
				A20000000000000000000015 /* BiometricGate.swift */,
				A20000000000000000000016 /* Clipboard.swift */,
				A20000000000000000000017 /* QRScanner.swift */,
				A20000000000000000000018 /* VaultCache.swift */,
				A20000000000000000000019 /* TOTP.swift */,
				A2000000000000000000001B /* Brand.swift */,
				A2000000000000000000001A /* HavelockVault.entitlements */,
				A20000000000000000000008 /* Assets.xcassets */,
				A20000000000000000000013 /* Info.plist */,
				A20000000000000000000014 /* HavelockVault-Bridging-Header.h */,
			);
			path = HavelockVault;
			sourceTree = "<group>";
		};
		A70000000000000000000003 /* HavelockVaultTests */ = {
			isa = PBXGroup;
			children = (
				A2000000000000000000000F /* HV1VectorTests.swift */,
				A20000000000000000000010 /* test-vectors.json */,
			);
			path = HavelockVaultTests;
			sourceTree = "<group>";
		};
		A70000000000000000000005 /* AutoFill */ = {
			isa = PBXGroup;
			children = (
				A20000000000000000000020 /* CredentialProviderViewController.swift */,
				A2000000000000000000002B /* Info.plist */,
				A2000000000000000000002C /* AutoFill.entitlements */,
				A2000000000000000000002D /* AutoFill-Bridging-Header.h */,
			);
			path = AutoFill;
			sourceTree = "<group>";
		};
		A70000000000000000000004 /* Products */ = {
			isa = PBXGroup;
			children = (
				A20000000000000000000011 /* HavelockVault.app */,
				A20000000000000000000012 /* HavelockVaultTests.xctest */,
				A2000000000000000000002A /* AutoFill.appex */,
			);
			name = Products;
			sourceTree = "<group>";
		};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
		A50000000000000000000001 /* HavelockVault */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = A80000000000000000000001 /* Build configuration list for PBXNativeTarget "HavelockVault" */;
			buildPhases = (
				A90000000000000000000001 /* Sources */,
				A60000000000000000000001 /* Frameworks */,
				AA0000000000000000000001 /* Resources */,
				AD0000000000000000000001 /* Embed Foundation Extensions */,
			);
			buildRules = (
			);
			dependencies = (
				AB0000000000000000000002 /* PBXTargetDependency */,
			);
			name = HavelockVault;
			productName = HavelockVault;
			productReference = A20000000000000000000011 /* HavelockVault.app */;
			productType = "com.apple.product-type.application";
		};
		A50000000000000000000002 /* HavelockVaultTests */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = A80000000000000000000002 /* Build configuration list for PBXNativeTarget "HavelockVaultTests" */;
			buildPhases = (
				A90000000000000000000002 /* Sources */,
				A60000000000000000000002 /* Frameworks */,
				AA0000000000000000000002 /* Resources */,
			);
			buildRules = (
			);
			dependencies = (
				AB0000000000000000000001 /* PBXTargetDependency */,
			);
			name = HavelockVaultTests;
			productName = HavelockVaultTests;
			productReference = A20000000000000000000012 /* HavelockVaultTests.xctest */;
			productType = "com.apple.product-type.bundle.unit-test";
		};
		A50000000000000000000003 /* AutoFill */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = A80000000000000000000004 /* Build configuration list for PBXNativeTarget "AutoFill" */;
			buildPhases = (
				A90000000000000000000003 /* Sources */,
				A60000000000000000000003 /* Frameworks */,
				AA0000000000000000000003 /* Resources */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = AutoFill;
			productName = AutoFill;
			productReference = A2000000000000000000002A /* AutoFill.appex */;
			productType = "com.apple.product-type.app-extension";
		};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
		A40000000000000000000001 /* Project object */ = {
			isa = PBXProject;
			attributes = {
				BuildIndependentTargetsInParallel = 1;
				LastSwiftUpdateCheck = 2700;
				LastUpgradeCheck = 2700;
				TargetAttributes = {
					A50000000000000000000001 = {
						CreatedOnToolsVersion = 27.3;
					};
					A50000000000000000000002 = {
						CreatedOnToolsVersion = 27.3;
						TestTargetID = A50000000000000000000001;
					};
				};
			};
			buildConfigurationList = A80000000000000000000003 /* Build configuration list for PBXProject "HavelockVault" */;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				Base,
			);
			mainGroup = A70000000000000000000001;
			productRefGroup = A70000000000000000000004 /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				A50000000000000000000001 /* HavelockVault */,
				A50000000000000000000002 /* HavelockVaultTests */,
				A50000000000000000000003 /* AutoFill */,
			);
		};
/* End PBXProject section */

/* Begin PBXCopyFilesBuildPhase section */
		AD0000000000000000000001 /* Embed Foundation Extensions */ = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = (
				A10000000000000000000029 /* AutoFill.appex in Embed Foundation Extensions */,
			);
			name = "Embed Foundation Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXCopyFilesBuildPhase section */

/* Begin PBXFrameworksBuildPhase section */
		A60000000000000000000003 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXResourcesBuildPhase section */
		AA0000000000000000000001 /* Resources */ = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A10000000000000000000008 /* Assets.xcassets in Resources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		AA0000000000000000000002 /* Resources */ = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A10000000000000000000010 /* test-vectors.json in Resources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		AA0000000000000000000003 /* Resources */ = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXResourcesBuildPhase section */

/* Begin PBXSourcesBuildPhase section */
		A90000000000000000000001 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A10000000000000000000001 /* HavelockVaultApp.swift in Sources */,
				A10000000000000000000002 /* ContentView.swift in Sources */,
				A10000000000000000000003 /* VaultModel.swift in Sources */,
				A10000000000000000000004 /* HV1.swift in Sources */,
				A10000000000000000000005 /* DeviceCrypto.swift in Sources */,
				A10000000000000000000006 /* DeviceStore.swift in Sources */,
				A10000000000000000000007 /* APIClient.swift in Sources */,
				A10000000000000000000015 /* BiometricGate.swift in Sources */,
				A10000000000000000000016 /* Clipboard.swift in Sources */,
				A10000000000000000000017 /* QRScanner.swift in Sources */,
				A10000000000000000000018 /* VaultCache.swift in Sources */,
				A10000000000000000000019 /* TOTP.swift in Sources */,
				A1000000000000000000001B /* Brand.swift in Sources */,
				A10000000000000000000009 /* argon2.c in Sources */,
				A1000000000000000000000A /* core.c in Sources */,
				A1000000000000000000000B /* encoding.c in Sources */,
				A1000000000000000000000C /* thread.c in Sources */,
				A1000000000000000000000D /* ref.c in Sources */,
				A1000000000000000000000E /* blake2b.c in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		A90000000000000000000002 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A1000000000000000000000F /* HV1VectorTests.swift in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		A90000000000000000000003 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A10000000000000000000020 /* CredentialProviderViewController.swift in Sources */,
				A10000000000000000000021 /* HV1.swift in Sources */,
				A10000000000000000000022 /* VaultCache.swift in Sources */,
				A10000000000000000000023 /* argon2.c in Sources */,
				A10000000000000000000024 /* core.c in Sources */,
				A10000000000000000000025 /* encoding.c in Sources */,
				A10000000000000000000026 /* thread.c in Sources */,
				A10000000000000000000027 /* ref.c in Sources */,
				A10000000000000000000028 /* blake2b.c in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXSourcesBuildPhase section */

/* Begin PBXContainerItemProxy section */
		A30000000000000000000002 /* PBXContainerItemProxy */ = {
			isa = PBXContainerItemProxy;
			containerPortal = A40000000000000000000001 /* Project object */;
			proxyType = 1;
			remoteGlobalIDString = A50000000000000000000003;
			remoteInfo = AutoFill;
		};
/* End PBXContainerItemProxy section */

/* Begin PBXTargetDependency section */
		AB0000000000000000000001 /* PBXTargetDependency */ = {
			isa = PBXTargetDependency;
			target = A50000000000000000000001 /* HavelockVault */;
			targetProxy = A30000000000000000000001 /* PBXContainerItemProxy */;
		};
		AB0000000000000000000002 /* PBXTargetDependency */ = {
			isa = PBXTargetDependency;
			target = A50000000000000000000003 /* AutoFill */;
			targetProxy = A30000000000000000000002 /* PBXContainerItemProxy */;
		};
/* End PBXTargetDependency section */

/* Begin XCBuildConfiguration section */
		AC0000000000000000000001 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ALWAYS_SEARCH_USER_PATHS = NO;
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				COPY_PHASE_STRIP = NO;
				DEBUG_INFORMATION_FORMAT = dwarf;
				ENABLE_TESTABILITY = YES;
				GCC_C_LANGUAGE_STANDARD = gnu17;
				GCC_PREPROCESSOR_DEFINITIONS = (
					"DEBUG=1",
					"$(inherited)",
				);
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				ONLY_ACTIVE_ARCH = YES;
				SDKROOT = iphoneos;
				SWIFT_ACTIVE_COMPILATION_CONDITIONS = DEBUG;
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		AC0000000000000000000002 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ALWAYS_SEARCH_USER_PATHS = NO;
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				COPY_PHASE_STRIP = NO;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_COMPILATION_MODE = wholemodule;
				SWIFT_VERSION = 5.0;
				VALIDATE_PRODUCT = YES;
			};
			name = Release;
		};
		AC0000000000000000000003 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				CODE_SIGN_ENTITLEMENTS = HavelockVault/HavelockVault.entitlements;
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				GENERATE_INFOPLIST_FILE = NO;
				HEADER_SEARCH_PATHS = (
					"$(SRCROOT)/Vendor/argon2/include",
					"$(SRCROOT)/Vendor/argon2/src",
				);
				INFOPLIST_FILE = HavelockVault/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				MARKETING_VERSION = 1.0.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.gyarneymedia.havelockvault;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SWIFT_OBJC_BRIDGING_HEADER = "HavelockVault/HavelockVault-Bridging-Header.h";
				SWIFT_VERSION = 5.0;
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Debug;
		};
		AC0000000000000000000004 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				CODE_SIGN_ENTITLEMENTS = HavelockVault/HavelockVault.entitlements;
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				GENERATE_INFOPLIST_FILE = NO;
				HEADER_SEARCH_PATHS = (
					"$(SRCROOT)/Vendor/argon2/include",
					"$(SRCROOT)/Vendor/argon2/src",
				);
				INFOPLIST_FILE = HavelockVault/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				MARKETING_VERSION = 1.0.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.gyarneymedia.havelockvault;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SWIFT_OBJC_BRIDGING_HEADER = "HavelockVault/HavelockVault-Bridging-Header.h";
				SWIFT_VERSION = 5.0;
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Release;
		};
		AC0000000000000000000005 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				BUNDLE_LOADER = "$(TEST_HOST)";
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				GENERATE_INFOPLIST_FILE = YES;
				HEADER_SEARCH_PATHS = (
					"$(SRCROOT)/Vendor/argon2/include",
					"$(SRCROOT)/Vendor/argon2/src",
				);
				MARKETING_VERSION = 1.0.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.gyarneymedia.havelockvault.tests;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SWIFT_VERSION = 5.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/HavelockVault.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/HavelockVault";
			};
			name = Debug;
		};
		AC0000000000000000000006 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				BUNDLE_LOADER = "$(TEST_HOST)";
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				GENERATE_INFOPLIST_FILE = YES;
				HEADER_SEARCH_PATHS = (
					"$(SRCROOT)/Vendor/argon2/include",
					"$(SRCROOT)/Vendor/argon2/src",
				);
				MARKETING_VERSION = 1.0.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.gyarneymedia.havelockvault.tests;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SWIFT_VERSION = 5.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/HavelockVault.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/HavelockVault";
			};
			name = Release;
		};
		AC0000000000000000000007 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_ENTITLEMENTS = AutoFill/AutoFill.entitlements;
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				GENERATE_INFOPLIST_FILE = NO;
				HEADER_SEARCH_PATHS = (
					"$(SRCROOT)/Vendor/argon2/include",
					"$(SRCROOT)/Vendor/argon2/src",
				);
				INFOPLIST_FILE = AutoFill/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
					"@executable_path/../../Frameworks",
				);
				MARKETING_VERSION = 1.0.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.gyarneymedia.havelockvault.autofill;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SKIP_INSTALL = YES;
				SWIFT_OBJC_BRIDGING_HEADER = "AutoFill/AutoFill-Bridging-Header.h";
				SWIFT_VERSION = 5.0;
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Debug;
		};
		AC0000000000000000000008 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_ENTITLEMENTS = AutoFill/AutoFill.entitlements;
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 1;
				GENERATE_INFOPLIST_FILE = NO;
				HEADER_SEARCH_PATHS = (
					"$(SRCROOT)/Vendor/argon2/include",
					"$(SRCROOT)/Vendor/argon2/src",
				);
				INFOPLIST_FILE = AutoFill/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
					"@executable_path/../../Frameworks",
				);
				MARKETING_VERSION = 1.0.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.gyarneymedia.havelockvault.autofill;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SKIP_INSTALL = YES;
				SWIFT_OBJC_BRIDGING_HEADER = "AutoFill/AutoFill-Bridging-Header.h";
				SWIFT_VERSION = 5.0;
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Release;
		};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
		A80000000000000000000001 /* Build configuration list for PBXNativeTarget "HavelockVault" */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				AC0000000000000000000003 /* Debug */,
				AC0000000000000000000004 /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		A80000000000000000000002 /* Build configuration list for PBXNativeTarget "HavelockVaultTests" */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				AC0000000000000000000005 /* Debug */,
				AC0000000000000000000006 /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		A80000000000000000000004 /* Build configuration list for PBXNativeTarget "AutoFill" */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				AC0000000000000000000007 /* Debug */,
				AC0000000000000000000008 /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		A80000000000000000000003 /* Build configuration list for PBXProject "HavelockVault" */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				AC0000000000000000000001 /* Debug */,
				AC0000000000000000000002 /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
/* End XCConfigurationList section */
	};
	rootObject = A40000000000000000000001 /* Project object */;
}
"""

(PROJECT / "project.pbxproj").write_text(PBX, encoding="utf-8")
print(PROJECT / "project.pbxproj")
