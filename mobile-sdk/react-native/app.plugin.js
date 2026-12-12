const fs = require("fs")
const { createRequire } = require("module")
const path = require("path")

// expo comes from the app. Linked from a checkout outside the app, as in the example app, this file finds it only
// through the app's folder.
function requireFromApp(id) {
  try {
    return require(id)
  } catch {
    return createRequire(path.join(process.cwd(), "package.json"))(id)
  }
}

const {
  AndroidConfig,
  IOSConfig,
  createRunOncePlugin,
  withEntitlementsPlist,
  withGradleProperties,
  withInfoPlist,
  withPodfileProperties,
  withXcodeProject,
} = requireFromApp("expo/config-plugins")
const { name, version } = require("./package.json")

// The chip applications iOS lets the app talk to, and the texts below: those of the iOS test app
// (the example repo's iOS app)
const CHIP_APPLICATION_IDS = [
  "A0000002471001",
  "A0000002472001",
  "A0000002472002",
  "A0000002472003",
  "00000000000000",
  "A0000001510000",
  "D3921000310001010408",
  "D3921000310001010100",
  "00A4040C07A0000002471001",
  "D3921000310001010401",
  "D392F000260100000001",
  "A0000002310100000000000000000000",
  "A0000002310200000000000000000000",
  "A0000002480300000000000000000000",
  "D2760000850101",
  "A000000151000000",
  "A000000063504B43532D3135",
  "D2500000024D465F564954414C45",
  "D250000002564954414C45",
  "D2500000044164E86C650101",
]

// Regula's frameworks are dynamic libraries (versions in mobile-sdk/ios/Package.swift). Xcode links and copies a Swift
// package's frameworks into the app only for the app's own packages, not for a pod's, so the app does it itself.
// Regula does not start unless DocumentReaderCore is loaded, and only a link loads it.
const REGULA_FRAMEWORKS = ["DocumentReader", "DocumentReaderCore", "RegulaCommon"]
const EMBED_REGULA_PHASE = "Embed Regula frameworks"
// DocumentReaderCore exports its own OpenSSL. Linked to the app, it would take the app's OpenSSL calls and the chip
// check would fail. Force-loading the OpenSSL of the SDK's chip reader keeps them ours, as in the ZKPassport app.
const FORCE_LOAD_OUR_OPENSSL = '"-Wl,-force_load,$(BUILT_PRODUCTS_DIR)/ZKPassportOpenSSL.framework/ZKPassportOpenSSL"'

/**
 * Sets what the iOS SDK needs from the app: the NFC entitlement, the chip applications, App Attest for the face
 * match, and the texts iOS shows when it asks for NFC, the camera and Face ID. A text or App Attest environment the
 * app already has is kept. Android needs nothing: the Android SDK's own manifest is merged into the app.
 *
 * `regulaLicence` adds the camera read of an ID without a chip: the path of our Regula licence file, from the
 * app's folder. The licence must list the app's id. Regula adds about 64 MB. On Android, Regula's libraries come
 * from https://maven.regulaforensics.com/RegulaDocumentReader: add it to `extraMavenRepos` of expo-build-properties.
 */
function withZKPassport(config, { regulaLicence } = {}) {
  config = withInfoPlist(config, (config) => {
    const infoPlist = config.modResults
    // Kept next to the ids the app's own NFC reads already use
    const selectIdentifiers = "com.apple.developer.nfc.readersession.iso7816.select-identifiers"
    infoPlist[selectIdentifiers] = [...new Set([...(infoPlist[selectIdentifiers] ?? []), ...CHIP_APPLICATION_IDS])]
    infoPlist.NFCReaderUsageDescription ??= "Reads the chip in your passport to check it."
    infoPlist.NSFaceIDUsageDescription ??= "Unlocks the ID saved on this phone."
    infoPlist.NSCameraUsageDescription ??=
      "Reads your passport's photo page, and matches your face to the passport photo on this phone."
    return config
  })
  config = withEntitlementsPlist(config, (config) => {
    const readerFormats = "com.apple.developer.nfc.readersession.formats"
    config.modResults[readerFormats] = [...new Set([...(config.modResults[readerFormats] ?? []), "TAG"])]
    config.modResults["com.apple.developer.devicecheck.appattest-environment"] ??= "production"
    return config
  })
  return regulaLicence ? withRegulaLicence(config, regulaLicence) : config
}

/**
 * Links the SDK's camera read with Regula, and puts the licence into the app from where it is, without a copy in
 * the native projects.
 */
function withRegulaLicence(config, regulaLicence) {
  config = withPodfileProperties(config, (config) => {
    config.modResults["zkpassport.cameraRead"] = "true"
    return config
  })
  config = withInfoPlist(config, (config) => {
    config.modResults.ZKPassportRegulaLicence = path.basename(regulaLicence)
    return config
  })
  config = withXcodeProject(config, (config) => {
    const { projectRoot, platformProjectRoot } = config.modRequest
    IOSConfig.XcodeUtils.addResourceFileToGroup({
      filepath: path.relative(platformProjectRoot, licenceFile(projectRoot, regulaLicence)),
      groupName: IOSConfig.XcodeUtils.getProjectName(projectRoot),
      isBuildFile: true,
      project: config.modResults,
    })
    linkAndEmbedRegulaFrameworks(config.modResults)
    return config
  })
  return withGradleProperties(config, (config) => {
    const { projectRoot, platformProjectRoot } = config.modRequest
    AndroidConfig.BuildProperties.updateAndroidBuildProperty(
      config.modResults,
      "zkpassport.regulaLicence",
      path.relative(platformProjectRoot, licenceFile(projectRoot, regulaLicence)),
    )
    return config
  })
}

function linkAndEmbedRegulaFrameworks(project) {
  const objects = project.hash.project.objects
  const phaseName = `"${EMBED_REGULA_PHASE}"`
  if (Object.values(objects.PBXCopyFilesBuildPhase ?? {}).some((phase) => phase.name === phaseName))
    return
  const appTarget = project.getTarget("com.apple.product-type.application")
  forceLoadOurOpenSSL(project, appTarget.target)
  const linkPhase = project.pbxFrameworksBuildPhaseObj(appTarget.uuid)
  const { buildPhase } = project.addBuildPhase(
    [],
    "PBXCopyFilesBuildPhase",
    EMBED_REGULA_PHASE,
    appTarget.uuid,
    "frameworks",
  )
  for (const name of REGULA_FRAMEWORKS) {
    const fileName = `${name}.framework`
    const fileRef = project.generateUuid()
    objects.PBXFileReference[fileRef] = {
      isa: "PBXFileReference",
      lastKnownFileType: "wrapper.framework",
      path: fileName,
      sourceTree: "BUILT_PRODUCTS_DIR",
    }
    objects.PBXFileReference[`${fileRef}_comment`] = fileName
    const addBuildFile = (phase, phaseName, settings) => {
      const buildFile = project.generateUuid()
      const comment = `${fileName} in ${phaseName}`
      objects.PBXBuildFile[buildFile] = {
        isa: "PBXBuildFile",
        fileRef,
        fileRef_comment: fileName,
        ...(settings && { settings }),
      }
      objects.PBXBuildFile[`${buildFile}_comment`] = comment
      phase.files.push({ value: buildFile, comment })
    }
    addBuildFile(linkPhase, "Frameworks")
    addBuildFile(buildPhase, EMBED_REGULA_PHASE, {
      ATTRIBUTES: ["CodeSignOnCopy", "RemoveHeadersOnCopy"],
    })
  }
}

function forceLoadOurOpenSSL(project, appTarget) {
  const configurationList = project.pbxXCConfigurationList()[appTarget.buildConfigurationList]
  for (const { value } of configurationList.buildConfigurations) {
    const settings = project.pbxXCBuildConfigurationSection()[value].buildSettings
    settings.OTHER_LDFLAGS = [].concat(
      settings.OTHER_LDFLAGS ?? '"$(inherited)"',
      FORCE_LOAD_OUR_OPENSSL,
    )
  }
}

function licenceFile(projectRoot, regulaLicence) {
  const file = path.resolve(projectRoot, regulaLicence)
  if (!fs.existsSync(file))
    throw new Error(`@zkpassport/react-native: no Regula licence at ${file}`)
  return file
}

module.exports = createRunOncePlugin(withZKPassport, name, version)
