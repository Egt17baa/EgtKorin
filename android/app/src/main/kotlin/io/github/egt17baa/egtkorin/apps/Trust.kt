// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.TrustedAppEntity

/** Pre-flight ruling 6, the app's one rule of trust: a trust row, a known signer, and the same one. */
fun isTrusted(
    row: AppScanResultEntity,
    trust: TrustedAppEntity?,
): Boolean = trust != null && row.signingDigest != null && trust.signingDigest == row.signingDigest
