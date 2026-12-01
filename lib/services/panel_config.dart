class PanelConfig {
  PanelConfig._();

  // Private panel connection address.
  // Change this URL when your panel address changes.
  static const String baseUrl =
      'https://primenet-vpn.onrender.com';

  static const String activateEndpoint =
      '/api/client/config';

  static const String statusEndpoint =
      '/api/client/status';

  static const String usageEndpoint =
      '/api/client/usage';
}
