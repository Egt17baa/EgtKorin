// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Locale
import javax.security.auth.x500.X500Principal

/**
 * Certificate authorities the app never trusts for its own HTTPS, whatever the phone's trust store says
 * (user requirement 2026-12-08, final review I4): eMudhra and its emSign PKI. In October 2026 the private
 * keys of eight eMudhra intermediates were recovered by outsiders; Mozilla and Chrome distrusted emSign ECC
 * Root CA - G3, and older phones keep trusting whatever their store shipped with.
 *
 * Two independent rules, each enough to refuse a chain ([refusal]):
 * 1. The SHA-256 of a certificate's SubjectPublicKeyInfo is in [SPKI_SHA256]: every certificate CCADB lists
 *    for eMudhra (roots, the eight compromised intermediates, every other intermediate). A key is refused in
 *    every certificate that carries it, cross-signed copies included.
 * 2. Backstop for anything the list does not know yet: the organization (O=) of the subject or the issuer
 *    contains "eMudhra" or "emSign" (every eMudhra certificate in CCADB names one of its companies there).
 *
 * Source of the hashes (docs/android.md, «Autoridades de certificación vetadas»): the CCADB reports
 * AllCertificateRecordsCSVFormatv4 and AllCertificatePEMsCSVFormat (ccadb.my.salesforce-sites.com), read on
 * 2026-12-08. Each PEM was checked against its CCADB certificate SHA-256 (first 16 hex digits in the
 * comments) before its SPKI was hashed; the eight compromised keys match the SPKI hashes published in the
 * oss-security disclosure of 2026-10-20 (openwall.com/lists/oss-security/2026/10/20/1).
 */
internal object DistrustedCas {
    /** Lowercase hex SHA-256 of the DER SubjectPublicKeyInfo of every refused key. */
    val SPKI_SHA256: Set<String> =
        setOf(
            // emSign roots: every "Root Certificate" record of eMudhra Technologies Limited in CCADB.
            // emSign ECC Root CA - C3; cert BC4D809B15189D78
            "eabc185c4e82d942b1a5978ba3c0181487d6b3b9974e5c49f72f6d0bd9637150",
            // emSign ECC Root CA - G3; cert 86A1ECBA089C4A8D
            "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782",
            // emSign Root CA - C1; cert 125609AA301DA0A2
            "b7408b4d2be0238ba37004dd34e276c6019bd2f24c9db7d4980f5f6c359a4bcc",
            // emSign Root CA - C2; cert 46CD083B47E80402
            "3f83a68c4e80fc3f4f487e3105ad146498e56a09a3ea223b2a2982943f5995d7",
            // emSign Root CA - G1; cert 40F6AF0346A99AA1
            "376a1a7082a593dccc20d561d119e9ab8d30f11cc321d0a37fa41f0df284e01c",
            // emSign Root CA - G2; cert 1AA0C2709E831BD6
            "71f8adeec2b58adbdf6205c98dde928a4254b03695193d7f9a63a9a2588095d0",
            // emSign Root CS CA - G2; cert 0D74EF67C88DE356, A455EB8D8DC03CC7
            "941ea0cbce0926d9f34ec667cee669b61fd39f4338fa0b91048d5749d8880d25",
            // emSign Root CS CA - G3; cert 7137FA71AD46BA68, F2EDAAFF3D9B701F
            "0a6c2b2ca5b364207954171987ac9d2178561569d8205457e77ca90c32ede282",
            // emSign Root Client Auth CA - G1; cert 6FB75190477405C2, 8ABFC40FAEAF13CB
            "b5ee1c904ac2aae39c92601ab466269c0c1cd0b96badbd251b0ed88e6c4ded68",
            // emSign Root Client Auth CA - G3; cert 63088538028E233C, BBD8B3D745EFB791
            "8dd3d055a7f47ffbca287285dcfd201dde92823ccc484d30f11cc40f079b3a3e",
            // emSign Root SMIME CA - G1; cert 47911BC8F32A11B0, A65160E9770D70D8
            "33836758bd871b8d464bd669b0b81832880b81e363fb8cbb21ba8e843a138858",
            // emSign Root SMIME CA - G3; cert B4CEEBA48EF8CCC6, F76A0D440C418DC5
            "5da77dc800f4c6fa93c6015aa6bd898fdb7c28d869e764571b25c00375a77755",
            // emSign Root TLS CA - G1; cert 9B913476EAB476E2, CEF71E70B7C29ADD
            "ece28e35289ce8621c72407949e5050052ad4607cc332eaf9b546029aacbfb7a",
            // emSign Root TLS CA - G3; cert 3094025792039A68, 7DD78D5F4F13459A
            "c619e4780ed8e0abeda24ad732567de4383a7ea941338f6d1a7d1b49ac792fe9",
            // emSign Root TSA CA - G2; cert 1997770A5633FB6D, 2C15C5E31F6C837D
            "1cbbd4cb5eec6a287e34636c07c78378fa3eb3c6d3fb0563286870f283d87034",
            // emSign Root TSA CA - G3; cert 75D2CE75979CF2A4, 873BE6F9EF305722
            "11567f2aaf4325c4044880c6ed2b37f1ca2586d87059cf254934d97c4fee89a5",
            // The 8 intermediates whose private keys were compromised in October 2026 (also cross-signed by
            // Sectigo, same key).
            // EM DV TLS CA - G3B; cert 42C4ACCD12C4F595, 45A883F349AEDFD5
            "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
            // EM DV TLS CA - G3C; cert 0164D7CEAE5BB909, 62B7F9868263F72F
            "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
            // EM EV TLS CA - G3B; cert 579480AEA166290B, E7568FE6E12331F4
            "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
            // EM EV TLS CA - G3C; cert 432EC25F0D28DE90, FD9D5C2DBBD4995A
            "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
            // EM OV CS CA - G3B; cert 9E39DE2881273ACC, A496E23AC0CAB815
            "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
            // EM OV CS CA - G3C; cert 4B2460A466F95FD4, 84112972B8E59D14
            "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
            // EM OV TLS CA - G3B; cert 5F1DED4DD590AF74, 98B896625C0C230A
            "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
            // EM OV TLS CA - G3C; cert 7485B51C0ED19287, CB6E15165AC802E9
            "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
            // Every other intermediate CCADB lists as operated by eMudhra (a cross-signed copy shares the key).
            // EM DV TLS CA - G2A; cert 72A9442AC03AF1E9, D6961022F9A55BBD
            "fff112fc55c9d5b2616a45455c326d290a17d38f06ec21116d624425da822728",
            // EM DV TLS CA - G2A-1; cert 122A5433D8A2A8C5, 3F13597D3355D341
            "ceb5298daeb8f59279480b46002c89f7755cc3a169514b11b810befc195a00d8",
            // EM DV TLS CA - G2B; cert 5F0D6380B345D409, 829EC444B8BE3DFD
            "04db3b7ddf683b1d4b5b64fe743a3a8d8c3d71f0c339d7dc25b343e665a9eb5b",
            // EM DV TLS CA - G2C; cert 0427EA3CB4A7B4CB, 8FE4701D088C2250
            "34556838281688d1c967d43d1372a1bbaf389277222f03e1017b18b348a1f00e",
            // EM DV TLS CA - G3A; cert 7C71CF3473266C9D, C83980CF0440CDEA
            "d45ce41f3b285436b8fd3e2b68e500f2835dd737035f2bcc489e9e48cf0cccd8",
            // EM DV TLS CA - G3A-1; cert 4896D51F6537A532, ECB8D30846BEF4B3
            "2ff90b0e2bd10089c13500a8cb86bee9027f7a71f12a1c074aa07bb8a08e2724",
            // EM EV TLS CA - G2A; cert 6984C2CCC0749F56, CD0EDF0FEB612D80
            "d16f35a2fc245c9aea23050fb48f69240aeb2892466cf998c518139fbd0fec0e",
            // EM EV TLS CA - G2A-1; cert 684B11E56AB72502, A57FACB931C9A203
            "27616f251b91b3df6a241b45854a5db0a7b1bedd13a296f5cacb670aeac460e5",
            // EM EV TLS CA - G2B; cert 43785B01437218B8, E072B30D7F5B8BCF
            "c2690b6bf35a9364e697735ec630bfd9d2cd59040e3908a66765168e3282b04e",
            // EM EV TLS CA - G2C; cert 0307BC756AAEA539, C3BC2B480FB1A1AB
            "1a942e3925b809896b4b291a8cd2e7bc5f1d533aa523b8353b2df377b0f0adbe",
            // EM EV TLS CA - G3A; cert 8344188BCBD9CECB, E21D0AE9D727D235
            "d8aaa5319de5242ec1734b988bdf330fec7dbd38206caf76656ee4836a216876",
            // EM EV TLS CA - G3A-1; cert BA0A3DA706F47DAC, D62657961AC9C5A9
            "f8db20c2d076249967beea91ec27c954a5d405863e0ed1231c3b8c7f1fbfc7ff",
            // EM OV CS CA - G2A; cert B861BBFBAF92E1FD, D5B4A8E4B3E881B6
            "6ca6b0e819309539b9627e00aa70d74a0919800f8f217e6197fb6946989ed264",
            // EM OV CS CA - G2A-1; cert 53BB70186A0D70A2, 6CE3E43327FD6694
            "12dd68cd491523b8e627ab6f192d32d6cbb3655275c17afa61bc511e7ca34d4c",
            // EM OV CS CA - G2B; cert 913F1A04B02814B6, FBD14D574D7D5223
            "0169613548123dab14afffcb5a3f0e804c70ac903f29ecad55ed43dc75f13881",
            // EM OV CS CA - G2C; cert 0250C8D47AC74406, EBAC91B8EC985332
            "c073efb31422ff4db99dc24d7442438e942c73cd3c61b529a8ba32542e946b86",
            // EM OV CS CA - G3A; cert 4FFC3046410087C2, 62CED756E591FA0B
            "4e8b3000146768d220e3b7fbc2bd2f46bfb3f76c563f82f0ab8a9b2563eeef00",
            // EM OV CS CA - G3A-1; cert BCDFEE2D58C7BF98, F3E525E51E2BB27C
            "c6fd1e9191185d5e2a09fc5d35674e0292b54ed426a98e3dc91b98443b186f0a",
            // EM OV TLS CA - G2A; cert 1CFC49C38642E8AC, F95D99B74A0FC39B
            "daa9724da8e1fe403aba0b412467db4e4b376c631eea8dcea4960929f4aeb9b8",
            // EM OV TLS CA - G2A-1; cert 291804EC866837CD, E0DA30FF7384B987
            "8c7870d7e1c55d0f06d77db49843efaf017371b7e28f4a71241ff1746f04a5fc",
            // EM OV TLS CA - G2B; cert 121C42490FECA63B, 6A7A93861982B664
            "8429351035ba90ba14ef3f7ae38ca35480605a0296aa6c263c6a9b26bb9a48e1",
            // EM OV TLS CA - G2C; cert DE767792E870BD32, ED82135F7D946673
            "aa4216dc80a7299ae6de08444bea2c588dc873631ebc563c0776d83a1b61e3ce",
            // EM OV TLS CA - G3A; cert 775BB88FB7FECCCA, E91CAD3A096E6C8A
            "32159657965e44ec9b1b7f0933475009e50479a0fae1dfbb236a8dad4ff7a6a6",
            // EM OV TLS CA - G3A-1; cert 1159D471B5746802, 259FF0963A0665BF
            "4aa7e0e79901d2709e94750e98a013e64dcbdc219c23bdea36b0afaaec4f12d9",
            // Soft-Net Secure Signing CA - C1; cert CCEC157DA0F0BD58
            "f8004e61e811655974f86b81c3787ff52148af9ad389f55a899cfc10b35c60d2",
            // UAE QTSP Advanced CA; cert 029F54FDDC7EC492
            "6a8df2fca50bf1410515d15a9ff4ac54a08179814bbd1d5a6282fa7cde817101",
            // UAE QTSP Device and Management CA; cert D9656F4E4D83F627
            "f641fa53945b53104aef0bb3e60b30e6634382e1981d2b10139f3562e2772fc3",
            // UAE QTSP Qualified eSeal CA LP; cert E3473AECEF108B1E
            "b59070cae663230be039709cd61524861fcb74ce05a4386370482f6721ef2a74",
            // UAE QTSP Qualified eSeal CA LP-QSCD; cert 6B1EA2DEE0F34A7E
            "0d7374f51e62e4da75736da7746ac9fcca1eb4e8e0c6575dfb3b8c55665b9c66",
            // UAE QTSP Qualified eSignature CA (NP); cert 8C5710BF16019197
            "58d28f754898adee937431d74fc1a3bee02b8a663444f254fc63a9a816f75ab8",
            // UAE QTSP Qualified eSignature CA NP-QSCD; cert DB9F48A53106A06A
            "23aef4af7046d73d0a5e9acee45fc0eab0208d2f1e81ad31c623cadbd6461ff2",
            // UAE QTSP TSA Issuing CA; cert 407418904F71B2A0
            "d6ec3e6cbf3dbd9ba738f88620d103de81ee0dd0ae8d8a599f0dcf9504a0b1fa",
            // UAE QTSP Validation Service CA; cert 3213CE37224C4E95
            "a3103835ccac5930d0e044fd9830df91fc61ad50e6e10d30d8f5588b395ec6e7",
            // eMudhra ECC Domain Validation Secure Server CA; cert 18FCE092FA3DDE45
            "f8e4c9e8cd6ea6e4fbb8c68249a36394ffc3d00318aea8f0516084b9ed07db81",
            // eMudhra ECC Extended Validation Secure Server CA; cert 67BBD91446D3ADEF
            "e22969af379ab98524470b9c64a0b2b8cb907151fd7a7fc5cd1f2469bdb7154c",
            // eMudhra ECC Organization Validation Secure Server CA; cert 742640AC67F8D71B
            "d4ca6e7bca81ea0133c06ddf6ca73521d4f2757b1af8f4b6e8359294fd3c3470",
            // eMudhra RSA Client Authentication and Secure Email CA; cert 25B749D722B0FC88
            "8813f72085ab18d4c4b8e9403414c441847a62d697e1f4e0c68898e307ceb001",
            // eMudhra RSA Domain Validation Secure Server CA; cert 5048DBABF41BD9EF
            "d7b1b5dfa191b05a900ce37534f4d8eb247f500d50b9d1a4cc2777c28eec7333",
            // eMudhra RSA Extended Validation Secure Server CA; cert 45C28BE4342F072C
            "c48b0eb4de6e6796594118874aee8dad7837ea47a78cf81a6197a88fd951b179",
            // eMudhra RSA Organization Validation Secure Server CA; cert 57C0788E51D7BD14
            "0fd359ea859a7377de6978fb222e4d09f88be511b7b34508574f1e706c4f82d7",
            // emSign CS CA - C2; cert B0E6BB9D6E7A94BC
            "278aea3b0066f410f0a74b6d341de6e4ef0c805cb4d079d02c79a91a174b7837",
            // emSign CS CA - G2; cert C2E4D1765005D5CA
            "fa2e516c2bb85c813250bd791da34d1f110e9c4a8c78a8bd834197d083637bc8",
            // emSign CS CA - G2; cert C58E88B283F4C11B
            "38fc3d6e2fb7c591c4c11c5bb1f9f46913be7f1c4acfeb7643f28fea39bea6df",
            // emSign CS CA - G3; cert 945CAA768EF29EF4
            "0f9db7a54896c137102f9d992e4413e49716bbeee02bb834d7e747562542e6b9",
            // emSign Class 1 CA - C1; cert 0EF7B863FAABC384
            "b4665eba997ed5f662949c2e822b5e14adff401af0cc246945266f5fab80e35b",
            // emSign Class 1 CA - G1; cert CF6D0333D0BE2C69
            "f1e62919c593884672332ca0d7d43d4fe6c242defcbc68ee24390b535d071b1f",
            // emSign Class 2 CA - C1; cert 05B30B3FC44F8575
            "c12ddf9f09fa23ed1a5fe511aef4623bb84f58f8d39e15f8ba2eaf024ced3a5b",
            // emSign Class 2 CA - G1; cert 63A8369DC824A42B
            "ddb1222b5107b05ff2c87e641d5f6c9d83be852fe28e28ef441092d70aeb02e7",
            // emSign Class 3 CA - C1; cert 69B0DD09B98F36A9
            "d7de9c05ce19a59f9d81cd9ff5e888cec4c3287d5470c510925a5eaa3b7cd54f",
            // emSign Class 3 CA - G1; cert 42DA1C562F80E46D
            "e1dda9bb414de47595a4f6d8bbed1c1f501e099633ddd833f5e15e634c6e4e1f",
            // emSign Client Auth CA - G1; cert A2F8EA7537CD5AF8
            "120a54edbb14d3cbd2b33ebf67010220374ae6c4f881dea68937bf8bff7174ad",
            // emSign Client Auth CA - G3; cert 2997C32BEFC8DFBF
            "89892e3c0b86ebb28b61bb198c593b73a91b27a6d8e024f20cabf983aaa97e1a",
            // emSign Device CA - C1; cert D034B18751BEE10A
            "5bb8639ff2309793b3489b01d68f912171142a136382ab3ef39720b4596210d3",
            // emSign Device CA - G1; cert 4C9198B673550858
            "22fc3bc2fe57a5c91f74594ec63dfb4810f0888d16021929d56386137af606f5",
            // emSign ECC CS CA - C3; cert A3AFD72375C1D7A8
            "421de4f594192d7ab488fbd77bf4ffeb71f94d2fab65e0fb77b4cc3d80769c34",
            // emSign ECC CS CA - G3; cert 0D6869A2B4F5DF77
            "0a11949b826e7d00a0c5f8d310b2d0d53f77f8402e03742b70a28550094a09da",
            // emSign ECC Class 1 CA - C3; cert FAD2E98649F1C606
            "12a9538ef01c1f70e01e23134d0657940e390b2af2fd972f99e1284669c49799",
            // emSign ECC Class 1 CA - G3; cert ABA6A65DCE8955BA
            "562f740ca039a1e6e3fe76b9006fbc103d803b1a7f7b3c564edbe24b5e23a50e",
            // emSign ECC Class 2 CA - C3; cert DB4591F878F6672F
            "ea7068b8a34041200a6ccca7db67c29c8dddc312b47e24f852fcdc4e310c40aa",
            // emSign ECC Class 2 CA - G3; cert 4E9B731567177E17
            "7ba89c4d89ea3c07aa472895e93d59f9d78f8407e3656f516f3162fbf87ce344",
            // emSign ECC Class 3 CA - C3; cert 5A9A03F2D3FE589B
            "ef27c5e407461fbe59c7d92cb8219794694841c5e54db3c554e87971c693174a",
            // emSign ECC Class 3 CA - G3; cert 7066A0F42F530E0D
            "8c26973807c965211c676b2f287279353209a709d0898b27923feb39238de945",
            // emSign ECC Device CA - C3; cert 3D4511D0A80AA949
            "6e915ef2d8286944381a50006b47d45665642c42803b5aecf7110bb3c9dd5671",
            // emSign ECC Device CA - G3; cert 70B9BA595412CF86
            "c844c56a21f48eac0437ecb3bbaa476ed9a3804e57cd3dddbe68bf5b36f7d613",
            // emSign ECC EV CS CA - C3; cert CB21097992402097
            "15376f44b0b1857bf376a7326727ad61ee0d69e0ffc21868da978c067bf2dffd",
            // emSign ECC EV CS CA - G3; cert 0BADA979B71402FE
            "10999cc87382ee51772de4f6b40e8d11e880ada388780f52d54629b74db191f3",
            // emSign ECC EV SSL CA - C3; cert C0A578F2109E6F42
            "5046252d54982aebf99d11aa0319e02b53fa8e9cb2de8c8b6469c5a5020f4059",
            // emSign ECC EV SSL CA - G3; cert 0116F17F97CDEF4A
            "7f4d74d75a846857fa5aaab7c322500aef7a3f5a7821ae1f606f55ffb43a3eee",
            // emSign ECC SMIME CA - G3; cert F5B3E914CDE2954F
            "56ef977f0f2900d02301d37f103fe78459aa528ef1eae52e738f5a384e33bc46",
            // emSign ECC SSL CA - C3; cert A061D445399714C3
            "4cfca6cecda04930a74734fcdddc694c7c5f1a5dad750f6c9e109f5d771e8f2e",
            // emSign ECC SSL CA - G3; cert 6B51D1DCF4EB7AEE
            "f4ed3c5ea849e062b9aa318d1fd218db85d0c611aff1db056db64304f370d710",
            // emSign ECC Time stamping CA - C3; cert 71D2EE4DDA251D92
            "75caea0c53b22717e992c8f3f423bf2127ab3fac265fb558895f134fc53623c2",
            // emSign ECC Time stamping CA - G3; cert C422AB86C1729E88
            "628389a5306d2ff30de784a4b4b8abbdcd1272eb0e0a6ecd6d2476f6ed53702a",
            // emSign EV CS CA - C2; cert 024998101210644F
            "0fa07b240a5441b610cca2789d747dcdcfe3a396d6e7bda6496b6f91efa90e0a",
            // emSign EV CS CA - G2; cert 69E2448C5F03EEDE
            "f9990a4ea082fa7ff79287d3c190d850ee903a3b1ea91d5ebb5651fcdaf93d14",
            // emSign EV SSL CA - C1; cert F6F159286A1401DE
            "6c9a5a1af4fe131a108b6fda9f51c6dcca39c8cae8b74d8e47217f352e69e49f",
            // emSign EV SSL CA - G1; cert 4334EEB2CC114F82
            "bb2b9b953e92b17de687fdc420edbf4efe5fb5170be34c02cc9d06f6b3a360a1",
            // emSign SMIME CA - G1; cert BA9E8A1FCC4154B0
            "fa1ea72910c99105c9f46ea1fd31dddada844d1f5daefdd1723abd73fdf934d1",
            // emSign SMIME CA - G1; cert B9E2588E93B5E536
            "c7bc3a6dc167d21d8664dd741e6cefd1f5493c00ffb6b9f7df06a02360d67718",
            // emSign SMIME CA - G3; cert 30444F40CAC26FFF
            "73999087c5a025748f16413ba63caa9d4082dd949242cc2a68d2854917fdd573",
            // emSign SSL CA - C1; cert F91AACA0E4E53374
            "56ef2b0a6eb61a13e93d422c90010e946fb1fd6244cdce3a36a52b59f7f04d5a",
            // emSign SSL CA - G1; cert 47B2EFBC3670E7DB
            "aafccd83af8f4bb25b08547e14bf9e01f1593a237aa575ec1f5b5cf5ab87945f",
            // emSign TLS CA - G1; cert DE029E40F6BB851D
            "88bc14017868ffac5c3036b570c80b3e2f13220b292f10353f1448a6cc49b78b",
            // emSign TLS CA - G3; cert 04E6DEA261B8720E
            "eef5de4a7457bcb5ef97d075cf337fc8209e4bc2473ecf681127ee7da0194cfa",
            // emSign TSA CA - G2; cert D4317853D206E7C3
            "73061185d2e093cd14796559eecaa57697c57718c4cec4a62e3d3caee2a65baf",
            // emSign TSA CA - G3; cert 7D9E3951568A20EF
            "bfd287ea8bbda66b68b51f70aa34a0bd7105fd8ef4212460a49b6dd63884eec2",
            // emSign Time Stamping CA - C1; cert 4D15E5199D88EAB1
            "ad446951a423d46ebdb77b1a60f09980c5d4d80b27e18bbfd5da4346154c08a4",
            // emSign Time Stamping CA - C2; cert 571FC70654AB8C1A
            "ed5cb9c88d0b11bf5df5815e1222e13eeaad26683316307cbeab84b8673f7e65",
            // emSign Time Stamping CA - G2; cert C3BE06C6B0A92334
            "0ce39965f7e40aab1da0295834788f192da49a0f216be9248d9bde82b3ad7a95",
        )

    private val ORGANIZATION_MARKERS = listOf("emudhra", "emsign")

    /** Why [chain] must be refused, or null if no certificate in it is from a distrusted CA. */
    fun refusal(chain: List<X509Certificate>): String? =
        chain.firstNotNullOfOrNull { cert ->
            when {
                spkiSha256(cert) in SPKI_SHA256 -> {
                    "distrusted key in ${cert.subjectX500Principal.name}"
                }

                distrustedOrganization(cert.subjectX500Principal) ||
                    distrustedOrganization(cert.issuerX500Principal) -> {
                    "distrusted organization in ${cert.subjectX500Principal.name}"
                }

                else -> {
                    null
                }
            }
        }

    /** SHA-256 of the SubjectPublicKeyInfo exactly as encoded in the certificate (not re-encoded). */
    fun spkiSha256(cert: X509Certificate): String {
        val spki = spkiDer(cert.tbsCertificate) ?: cert.publicKey.encoded
        return MessageDigest.getInstance("SHA-256").digest(spki).joinToString("") { "%02x".format(it) }
    }

    /**
     * The raw SubjectPublicKeyInfo of a DER TBSCertificate: the element after the optional `[0]` version,
     * serial, signature algorithm, issuer, validity and subject. Null if the encoding is not what X.509 says.
     */
    @Suppress("ReturnCount") // a strict parser: each malformed step ends it
    internal fun spkiDer(tbs: ByteArray): ByteArray? {
        val outer = Der.element(tbs, 0) ?: return null
        var at = outer.contentStart
        var first = Der.element(tbs, at) ?: return null
        if (first.tag == CONTEXT_VERSION) at = first.end
        repeat(FIELDS_BEFORE_SPKI) {
            first = Der.element(tbs, at) ?: return null
            at = first.end
        }
        val spki = Der.element(tbs, at)?.takeIf { it.tag == SEQUENCE && it.end <= outer.end } ?: return null
        return tbs.copyOfRange(at, spki.end)
    }

    private const val CONTEXT_VERSION = 0xA0
    private const val SEQUENCE = 0x30
    private const val FIELDS_BEFORE_SPKI = 5 // serial, signature, issuer, validity, subject

    private fun distrustedOrganization(name: X500Principal): Boolean =
        organizations(name).any { o ->
            val lower = o.lowercase(Locale.ROOT)
            ORGANIZATION_MARKERS.any { it in lower }
        }

    /**
     * The values of every O (organizationName, 2.5.4.10) attribute of [name], unescaped. RFC 2253 form:
     * attributes separated by unescaped `,` or `+`, `\` escapes the next character, `#` starts a hex value
     * (left as it is: it never spells a name in clear).
     */
    fun organizations(name: X500Principal): List<String> {
        val text = name.getName(X500Principal.RFC2253)
        val values = mutableListOf<String>()
        val current = StringBuilder()
        var escaped = false
        for (c in text) {
            when {
                escaped -> {
                    current.append(c)
                    escaped = false
                }

                c == '\\' -> {
                    escaped = true
                }

                c == ',' || c == '+' -> {
                    organization(current.toString())?.let(values::add)
                    current.clear()
                }

                else -> {
                    current.append(c)
                }
            }
        }
        organization(current.toString())?.let(values::add)
        return values
    }

    private fun organization(attribute: String): String? {
        val type = attribute.substringBefore('=', "").trim()
        val isOrganization = type.equals("O", ignoreCase = true) || type == "2.5.4.10"
        return if (isOrganization) attribute.substringAfter('=') else null
    }
}

/** Just enough DER to walk a TBSCertificate: definite lengths, single-byte tags. */
private object Der {
    class Element(
        val tag: Int,
        val contentStart: Int,
        val end: Int,
    )

    private const val LONG_FORM = 0x80
    private const val MAX_LENGTH_BYTES = 4
    private const val BYTE = 0xFF
    private const val BITS = 8

    @Suppress("ReturnCount") // a strict parser: each malformed step ends it
    fun element(
        der: ByteArray,
        at: Int,
    ): Element? {
        val tag = der.getOrNull(at)?.toInt()?.and(BYTE) ?: return null
        val first = der.getOrNull(at + 1)?.toInt()?.and(BYTE) ?: return null
        var start = at + 2
        var length = first.toLong()
        if (first and LONG_FORM != 0) {
            val count = first and LONG_FORM.inv()
            if (count == 0 || count > MAX_LENGTH_BYTES) return null
            length = 0
            repeat(count) { i ->
                val b = der.getOrNull(at + 2 + i)?.toInt()?.and(BYTE) ?: return null
                length = (length shl BITS) or b.toLong()
            }
            start += count
        }
        val end = start + length
        return if (end <= der.size) Element(tag, start, end.toInt()) else null
    }
}
