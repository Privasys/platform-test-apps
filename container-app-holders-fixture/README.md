# container-app-holders-fixture

The smallest app with holder folders: one `app_storage` resource, a `/health`
probe, nothing else. It stays deployed on the dev host so every runtime roll
loads an app whose volume root the runtime keeps immutable. tdx-v0.2.183 broke
that path (`.privasys` could not be created under the immutable root), and the
dev roll did not catch it because no dev app had holder folders.
