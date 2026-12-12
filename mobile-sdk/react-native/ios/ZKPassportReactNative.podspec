require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'ZKPassportReactNative'
  s.version        = package['version']
  s.summary        = package['description']
  s.description    = package['description']
  s.author         = 'ZKPassport'
  s.homepage       = 'https://zkpassport.id'
  s.platforms      = { :ios => '16.4' }
  s.swift_version  = '5.9'
  s.source         = { git: '' }

  s.dependency 'ExpoModulesCore'

  # The camera read of an ID without a chip, with Regula (about 64 MB): set by the config plugin's `regulaLicence`
  podfile_properties_path = File.join(Pod::Config.instance.installation_root, 'Podfile.properties.json')
  camera_read = File.exist?(podfile_properties_path) &&
    JSON.parse(File.read(podfile_properties_path))['zkpassport.cameraRead'] == 'true'

  # The iOS SDK is a Swift package, not published yet, so it is found by its folder.
  # realpath: npm installs this package as a link, and the SDK sits next to the real folder.
  spm_dependency(s, url: File.expand_path('../../ios', File.realpath(__dir__)), requirement: {},
                 products: camera_read ? ['ZKPassport', 'ZKPassportCameraRead'] : ['ZKPassport'])

  s.source_files = '**/*.swift'
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_ACTIVE_COMPILATION_CONDITIONS' => camera_read ? '$(inherited) ZKPASSPORT_CAMERA_READ' : '$(inherited)',
  }
end
