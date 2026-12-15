# Google Nest 2.1 · installation and recovery

Version 2.1.0, build 9. Use IP-Symcon Module Control with the approved merged revision of fisart/GoogleNestCameras. Keep the existing library, module GUID, NESTCAM prefix and instance IDs. Update Portal and Dokumentation separately. Keep the current encrypted recovery generation and vault recovery copy before changes.

### User-defined hooks and camera status

After startup, check WebHook Control → Hooks (User-Defined). Each configured viewer keeps its dashboard, base viewer, optional individual camera paths and signed Google event path. The module migrates its own internal routes. Finish any pending WebHook Control changes first. A conflicting owner blocks registration. Resolve the conflict before reapplying Nest. The ManagedHookPaths attribute records only the paths managed by this instance. Disabling web access leaves the signed event path active. Disabling the instance removes its managed paths.

Portal 1.46 discovers active Nest dashboards from this list. Verify both links and the System portal return button using a signed-in browser. For native Secrets, a ready adapter and its bound backend identify the same vault.

The overview distinguishes Google’s online and offline counts from missing status. A successful video playback leaves a timestamp under a hashed camera key in this tab. For five minutes it can indicate recent playback where Google reports no status. The dashboard never starts a stream to check connectivity.

## System layout

System Portal → authenticated Nest dashboard → selected WebRTC viewer → Google Smart Device Management. The dashboard reads the local discovery cache. Starting the dashboard opens no camera. Each selected camera negotiates its own browser WebRTC session. Google Pub/Sub sends signed notifications to a separate server endpoint. Native Secrets checks browser sessions and stores credentials. Configuration Backup reads a separate, credential-free export.

## First installation

1. Choose a Google account with access to the intended Home. In Google Cloud enable Smart Device Management, configure OAuth consent and a web application client with the exact redirect registered for this connection. Associate the client with the Device Access project. Keep Advanced Protection intact. A blocked Google consent screen requires resolution with Google or an eligible account. A Google Cloud project number is different from the Device Access project ID.
2. In native Secrets create a Global GoogleNest record with the ClientSecret field. Put its path in GlobalClientRecord. In the server-local record specified by OAuthConnectionIdent save the connection name, Device Access project ID, enterprise ID, OAuth client ID, redirect URI and SDM scope. An existing Local ClientSecret reference to Global also works. Never paste credentials into the configuration JSON.
3. Select an enabled native backend with a bound frontend on your trusted HTTPS origin. A native-only compatibility adapter may remain selected during migration. Select the Portal, documentation and central backup instances. Use one token master per independent authorization. Assign a unique base viewer hook. Keep debug disabled normally.
4. Generate the authorization URL in the Symcon console. Complete Google sign-in and consent personally. Paste the full returned HTTPS URL into the matching instance promptly, apply the setting and exchange it once. The v2 flow verifies state, stores new grants locally in Secrets, clears the spent redirect and reapplies. A fresh grant is required when the project, client or installation changes.
5. Discover devices and select Pool by its stable device identity. Review room names, visibility and event mappings before enabling automation. Confirm live playback from a signed-in browser. A Test viewer can operate real equipment. Verify the thermostat display without pressing Apply.
6. For Pub/Sub select authenticated push with a dedicated service account. Set EventAudience to the exact configured audience and EventServiceAccount to the exact sender email. Ensure the reverse proxy preserves Authorization and the runtime supports OpenSSL and verified HTTPS. Unconfigured or unsigned pushes are rejected. Preserve the old subscription until a signed test succeeds. New viewers use /hook/webhook_for_google_events_<id>. Existing legacy owners can retain /hook/webhook_for_google_events.

## Using the dashboard

Open Portal → Smart Home → Google Nest. Cameras & clips opens the Cameras tab. The protected address is /hook/google_nest_<id>. The viewer hook and previously generated individual camera links also require a passkey session. Use the browser video controls for fullscreen. Device preferences control presentation only. Hiding a device is not an access restriction.

Overview reports device counts and the last synchronization. Cameras opens one selected stream. Displays and Thermostats show reported capabilities and measurements. Unknown connectivity means the trait was unavailable. Events filters the last 100 recognized notifications. Diagnostics reports the registered build, token expiry, refresh interval, event settings and a bounded 16 KB diagnostic log. Copy or clear it there. Administration downloads JSON and previews restores. Language switches between English and German. The refresh button reads the current cache. Use Refresh Google SDM devices in the console for a fresh Google request.

## Thermostat controls

Open Portal → Smart Home → Google Nest → Thermostats. Check the room, current temperature, humidity, operating mode and target. The fan timer is separate from automatic heating or cooling. All users with access to this protected dashboard can operate its visible supported thermostats.

1. Choose Temperature, Mode, Eco or Fan. Each section has its own draft. Switching sections or refreshing discards that draft.
2. Choose a supported setting and review the room and proposed value above **Apply**. The German interface uses **Übernehmen**. Applying a change on Test can affect the same physical device as Google Home.
3. Wait for Google confirmation before making another change. A concurrent change cancels the request. If Google rejects it, check permissions and supported settings. If confirmation is missing, check Google Home before retrying. The module never retries a command automatically.

Heat and Cool adjust one target. Heat / Cool adjusts both limits together, with heating below cooling. The dashboard uses Celsius, 0.5 °C adjustments and a 9–32 °C input range. Google can enforce tighter limits. Switch Eco off before adjusting mode or temperature. Select an active mode before enabling Eco. Start a supported fan timer for 15, 30, 60 or 120 minutes, or stop an active timer.

An offline device, missing connectivity, an inactive viewer or stale discovery data disables controls. Refresh the Google device list in the console if needed. The browser checks your passkey session and uses a same-origin request with a session token. The server checks the current device with Google before submitting one allowed command, then reads it again to confirm the result. The backup format and user-defined hooks are unchanged.

For offline verification run `php -n .tests/thermostat.php` and `node .tests/thermostat.cjs` with Playwright and Chromium installed. Both use simulations. See [Google thermostat capabilities](https://developers.google.com/nest/device-access/api/thermostat).

## Security and migration

Keep the module on the same trusted HTTPS origin as the passkey Portal. All dashboard users with a valid session can access administration. Restrict deployment accordingly. Session expiry or revocation prevents new requests. The viewer checks the session again every minute. Changes require same-origin POST with a session-bound expiring token. The HTMLBox contains a link only.

Existing master token variables remain available until migration. Inventory external consumers and mirror instances before choosing Migrate master tokens. The action writes the grant to Local NestGrants/Viewer<id>, verifies it, switches the master and clears both old token values. External variable consumers must be migrated separately before clearing those values. Reauthorizing under v2 uses the vault for newly issued grants. Never copy a production refresh token to Test.

## Configuration and recovery

ExportConfiguration and ExportConfigurationBackup use the same NestCameraViewer.v1 payload. ValidateConfigurationBackup checks format and types without calling Google or Secrets. PreviewConfigurationImport reports changed fields, local dependency checks and a confirmation hash bound to the current instance and settings. Review a fresh preview before ImportConfiguration. The web interface handles this confirmation automatically after your explicit approval. The console requires the preview hash. Imports disable the module, web access and debug. Verify all local IDs, hook ownership, device mappings, consent and vault bindings before enabling. Never apply a test restore to a production instance.

The central service discovers the native interfaces through the NESTCAM prefix. A legacy properties-only generation is not a v1 native export. Keep legacy data available for manual reconstruction. Archive configuration and the encrypted vault separately. Runtime credentials, authorization responses, streams, device caches, timers, diagnostic logs and event history are intentionally excluded. For a lost machine recover the vault and reviewed configuration separately, then verify or renew Google consent. An accepted hash proves format compatibility only.

## Operation and faults

- 101 means startup is waiting for the kernel or Secrets. Review the first startup before applying manually. The StartupTimer retries dependency checks at one-second intervals for a bounded period.
- 102 means the module completed initialization. Verify actual video, event delivery and timers independently. 104 means disabled.
- 200 indicates missing OAuth metadata, a missing grant or unavailable Secrets. Check the local EnterpriseID, client binding and Global reference.
- 201 indicates an empty device inventory. Check Home membership and consent. 202 covers Google API or hook registration failures. Inspect the last request status. Fix expired grants through fresh consent. Temporary network, quota and server failures retry when refresh is enabled.
- RefreshTimer polls devices at AutoRefreshSeconds. PulseResetTimer clears motion pulses. Check for stale device names and remove obsolete event mappings after hardware changes. Removing a device from Google Home is a separate owner decision.
- For rollback stop use of the new pages and preserve the encrypted generation. Publish an approved revert through GitHub and update through Module Control. A pre-v2 viewer cannot read migrated vault grants. Plan fresh consent and passkey protection before enabling it.

## Acceptance and handover

Hermitage Test is the first target. Confirm installed library versions, selected backend, portal links, anonymous denial, same-session navigation, logout, signed delivery, Pool-only playback and isolated restore. Measure signed-in Portal performance before and after. Confirm cold start separately. Check Berlin compatibility before a production change. No deployed release, live consent or restore is implied by this manual.

Google references are [Device Access](https://developers.google.com/nest/device-access/get-started) and [authenticated push](https://cloud.google.com/pubsub/docs/authenticate-push-subscriptions).

## Configuration reference

| Property | Type | Default |
|---|---|---|
| Enabled | Boolean | true |
| WebEnabled | Boolean | true |
| UseVaultTokens | Boolean | false |
| DevicePreferences | String | "[]" |
| VaultInstanceID | Integer | 0 |
| ViewerAuthIdent | String | "NestCameraViewer/Auth" |
| OAuthConnectionIdent | String | "GoogleNest/SharedConnection" |
| OAuthSetupConnectionName | String | "Hermitage Nest" |
| OAuthSetupProjectID | String | "" |
| OAuthSetupEnterpriseID | String | "" |
| OAuthSetupClientID | String | "" |
| OAuthSetupClientSecret | String | "" |
| OAuthSetupRedirectURI | String | "https://www.google.com" |
| OAuthSetupScope | String | "https://www.googleapis.com/auth/sdm.service" |
| BootstrapAuthorizationCode | String | "" |
| SelectedDeviceName | String | "" |
| HookName | String | "nestcam" |
| IsTokenMaster | Boolean | false |
| ExternalAccessTokenVariableID | Integer | 0 |
| ExternalRefreshTokenVariableID | Integer | 0 |
| AuthMode | Integer | 2 |
| AutoExtend | Boolean | true |
| Debug | Boolean | false |
| AutoRefreshSeconds | Integer | 0 |
| MotionPulseSeconds | Integer | 10 |
| ManualEventDeviceMappings | String | "[]" |
| PortalInstanceID | Integer | 0 |
| DocumentationInstanceID | Integer | 0 |
| BackupInstanceID | Integer | 0 |
| EventAudience | String | "" |
| EventServiceAccount | String | "" |
| GlobalClientRecord | String | "" |

AuthMode is retained for compatibility and cannot turn off passkey checks. OAuthSetupClientSecret and BootstrapAuthorizationCode are excluded from exports. Leave legacy secret fields blank.

## Child objects

- ViewerHTML — Protected dashboard link
- StreamStatus — Connection and playback result
- SelectedCameraLabel — Camera label
- ExpiresAt — Current stream expiry
- AccessToken — Legacy credential, excluded from backups
- AccessTokenExpiresAt — Access token expiry
- RefreshToken — Legacy grant, excluded from backups
- AuthorizationURL — Temporary Google consent address

## Internal state

Runtime-only attributes include EventHistory, CachedDevicesJson, LastOfferSummary, LastAnswerSummary, RegisteredHookName, UseInstanceEventHook, RegisteredCameraHooksJson, HookDeviceMapJson, OAuthLastState, OAuthBootstrapCompleted, LastGoogleError, DeviceCatalogJson, VariableCatalogJson, KnownDeviceCategoryIdentsJson, KnownVariableCatalogKeysJson, ManagedActionScriptID, UnknownEventDevicesJson, EventCorrelationCacheJson, PulseResetQueueJson. Rebuild these from the reviewed settings and discovery. Hooks and generated object IDs are local to each installation.
