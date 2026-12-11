// Windows Schannel transport. Authenticate the exact certificate before MQTT CONNECT.
struct Tls {
    HMODULE sspi, crypt;
    PSecurityFunctionTableA api;
    CredHandle credential;
    CtxtHandle context;
    bool has_credential, has_context;
    SecPkgContext_StreamSizes sizes;
    unsigned encrypted, plain_at, plain_size;
    BYTE input[65536], output[65536];
};

static void tls_close(Tls* t) {
    if (!t) return;
    if (t->has_context) t->api->DeleteSecurityContext(&t->context);
    if (t->has_credential) t->api->FreeCredentialsHandle(&t->credential);
    if (t->crypt) FreeLibrary(t->crypt);
    if (t->sspi) FreeLibrary(t->sspi);
    SecureZeroMemory(t, sizeof(*t));
    release(t);
}

static bool tls_read_more(Tls& t, SOCKET s, DWORD start, DWORD timeout) {
    if (t.encrypted == sizeof(t.input) || ready(s, false, start, timeout) <= 0) return false;
    int n = recv(s, (char*)t.input + t.encrypted, sizeof(t.input) - t.encrypted, 0);
    if (n <= 0) return false;
    t.encrypted += (unsigned)n;
    return true;
}

static void tls_keep_extra(Tls& t, unsigned extra) {
    unsigned at = t.encrypted - extra;
    for (unsigned i = 0; i < extra; ++i) t.input[i] = t.input[at + i];
    t.encrypted = extra;
}

static bool tls_verify(Tls& t, const BYTE* pin) {
    decltype(&CertGetCertificateContextProperty) property = (decltype(property))GetProcAddress(t.crypt, "CertGetCertificateContextProperty");
    decltype(&CertFreeCertificateContext) free_cert = (decltype(free_cert))GetProcAddress(t.crypt, "CertFreeCertificateContext");
    decltype(&CertVerifyTimeValidity) valid_time = (decltype(valid_time))GetProcAddress(t.crypt, "CertVerifyTimeValidity");
    PCCERT_CONTEXT cert = 0;
    if (!property || !free_cert || !valid_time ||
        t.api->QueryContextAttributesA(&t.context, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert) != SEC_E_OK || !cert)
        return false;
    BYTE digest[32];
    DWORD size = sizeof(digest);
    bool ok = valid_time(0, cert->pCertInfo) == 0 &&
        property(cert, CERT_SHA256_HASH_PROP_ID, digest, &size) && size == sizeof(digest);
    unsigned mismatch = 0;
    if (ok) for (unsigned i = 0; i < sizeof(digest); ++i) mismatch |= digest[i] ^ pin[i];
    free_cert(cert);
    return ok && !mismatch;
}

static bool tls_handshake(Tls& t, SOCKET s, const BYTE* pin, DWORD start, DWORD timeout) {
    t.sspi = LoadLibraryExW(L"secur32.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
    t.crypt = LoadLibraryExW(L"crypt32.dll", 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!t.sspi || !t.crypt) return false;
    INIT_SECURITY_INTERFACE_A init = (INIT_SECURITY_INTERFACE_A)GetProcAddress(t.sspi, "InitSecurityInterfaceA");
    if (!init || !(t.api = init())) return false;
    SCHANNEL_CRED settings;
    SecureZeroMemory(&settings, sizeof(settings));
    settings.dwVersion = SCHANNEL_CRED_VERSION;
    settings.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    settings.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
    if (t.api->AcquireCredentialsHandleA(0, (char*)UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                        0, &settings, 0, 0, &t.credential, 0) != SEC_E_OK) return false;
    t.has_credential = true;
    const unsigned flags = ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT |
        ISC_REQ_SEQUENCE_DETECT | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MANUAL_CRED_VALIDATION;
    for (unsigned i = 0; i < 20 && GetTickCount() - start < timeout; ++i) {
        SecBuffer in[2] = {{t.encrypted, SECBUFFER_TOKEN, t.input}, {0, SECBUFFER_EMPTY, 0}};
        SecBuffer out = {0, SECBUFFER_TOKEN, 0};
        SecBufferDesc input = {SECBUFFER_VERSION, 2, in};
        SecBufferDesc output = {SECBUFFER_VERSION, 1, &out};
        ULONG negotiated = 0;
        SECURITY_STATUS status = t.api->InitializeSecurityContextA(&t.credential,
            t.has_context ? &t.context : 0, 0, flags, 0, SECURITY_NATIVE_DREP,
            t.has_context ? &input : 0, 0, &t.context, &output, &negotiated, 0);
        if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) t.has_context = true;
        bool sent = !out.cbBuffer || transfer(s, (BYTE*)out.pvBuffer, out.cbBuffer, true, start, timeout);
        if (out.pvBuffer) t.api->FreeContextBuffer(out.pvBuffer);
        if (!sent) return false;
        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            if (!tls_read_more(t, s, start, timeout)) return false;
            continue;
        }
        unsigned extra = in[1].BufferType == SECBUFFER_EXTRA ? in[1].cbBuffer : 0;
        if (extra > t.encrypted) return false;
        tls_keep_extra(t, extra);
        if (status == SEC_E_OK)
            return (negotiated & ISC_RET_CONFIDENTIALITY) && tls_verify(t, pin) &&
                t.api->QueryContextAttributesA(&t.context, SECPKG_ATTR_STREAM_SIZES, &t.sizes) == SEC_E_OK &&
                t.sizes.cbMaximumMessage && t.sizes.cbMaximumMessage <= 16384 &&
                t.sizes.cbHeader + t.sizes.cbTrailer <= sizeof(t.output) - t.sizes.cbMaximumMessage;
        if (status != SEC_I_CONTINUE_NEEDED || (!extra && !tls_read_more(t, s, start, timeout))) return false;
    }
    return false;
}

static bool tls_decrypt(Tls& t, SOCKET s, DWORD start, DWORD timeout) {
    for (unsigned i = 0; i < 20; ++i) {
        if (!t.encrypted && !tls_read_more(t, s, start, timeout)) return false;
        SecBuffer buffers[4] = {{t.encrypted, SECBUFFER_DATA, t.input}, {0, SECBUFFER_EMPTY, 0},
                               {0, SECBUFFER_EMPTY, 0}, {0, SECBUFFER_EMPTY, 0}};
        SecBufferDesc desc = {SECBUFFER_VERSION, 4, buffers};
        SECURITY_STATUS status = t.api->DecryptMessage(&t.context, &desc, 0, 0);
        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            if (!tls_read_more(t, s, start, timeout)) return false;
            continue;
        }
        if (status != SEC_E_OK) return false;
        unsigned extra = 0;
        t.plain_at = t.plain_size = 0;
        for (unsigned j = 0; j < 4; ++j) {
            if (buffers[j].BufferType == SECBUFFER_DATA) {
                t.plain_size = buffers[j].cbBuffer;
                const BYTE* data = (const BYTE*)buffers[j].pvBuffer;
                if (t.plain_size > sizeof(t.output)) return false;
                for (unsigned k = 0; k < t.plain_size; ++k) t.output[k] = data[k];
            } else if (buffers[j].BufferType == SECBUFFER_EXTRA) extra = buffers[j].cbBuffer;
        }
        if (extra >= t.encrypted) return false;
        tls_keep_extra(t, extra);
        if (t.plain_size) return true;
    }
    return false;
}

static bool transport(SOCKET s, Tls* t, BYTE* data, unsigned size, bool writing, DWORD start, DWORD timeout) {
    if (!t) return transfer(s, data, size, writing, start, timeout);
    // Every iteration consumes bytes, with the packet deadline checked per record.
    for (unsigned ix = 0, limit = size; ix < limit && size && GetTickCount() - start < timeout; ++ix) {
        unsigned count;
        if (writing) {
            count = size < t->sizes.cbMaximumMessage ? size : t->sizes.cbMaximumMessage;
            unsigned header = t->sizes.cbHeader;
            SecBuffer buffers[4] = {{header, SECBUFFER_STREAM_HEADER, t->output},
                {count, SECBUFFER_DATA, t->output + header},
                {t->sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, t->output + header + count},
                {0, SECBUFFER_EMPTY, 0}};
            // The output buffer is also used for previously decrypted data. Preserve it here.
            BYTE* record = (BYTE*)HeapAlloc(GetProcessHeap(), 0, header + count + t->sizes.cbTrailer);
            if (!record) return false;
            buffers[0].pvBuffer = record;
            buffers[1].pvBuffer = record + header;
            buffers[2].pvBuffer = record + header + count;
            for (unsigned i = 0; i < count; ++i) record[header + i] = data[i];
            SecBufferDesc desc = {SECBUFFER_VERSION, 4, buffers};
            bool ok = t->api->EncryptMessage(&t->context, 0, &desc, 0) == SEC_E_OK;
            ok = ok && transfer(s, record, buffers[0].cbBuffer + buffers[1].cbBuffer + buffers[2].cbBuffer, true, start, timeout);
            SecureZeroMemory(record, header + count + t->sizes.cbTrailer);
            release(record);
            if (!ok) return false;
        } else {
            if (t->plain_at == t->plain_size && !tls_decrypt(*t, s, start, timeout)) return false;
            unsigned available = t->plain_size - t->plain_at;
            count = size < available ? size : available;
            for (unsigned i = 0; i < count; ++i) data[i] = t->output[t->plain_at + i];
            t->plain_at += count;
        }
        data += count;
        size -= count;
    }
    return size == 0;
}
