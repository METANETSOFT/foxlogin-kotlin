package app.foxlogin

import java.util.concurrent.ConcurrentHashMap

/**
 * Where the session (refresh token, access token and user) is kept between process restarts, and
 * for 15 minutes the verifier of the magic links this client asked for.
 *
 * Implement this to persist the session securely: on Android, wrap `EncryptedSharedPreferences`
 * (see the README for a ready-made adapter snippet); on the JVM, wrap whatever secret store your
 * application already uses. [MemorySessionStorage] (the default) keeps the session in memory
 * only, so it is lost on process exit.
 */
public interface SessionStorage {
    public suspend fun get(key: String): String?
    public suspend fun set(key: String, value: String)
    public suspend fun remove(key: String)
}

/** Keeps the session in memory only. The safe default; lost on process exit. */
public class MemorySessionStorage : SessionStorage {
    private val map = ConcurrentHashMap<String, String>()

    override suspend fun get(key: String): String? = map[key]

    override suspend fun set(key: String, value: String) {
        map[key] = value
    }

    override suspend fun remove(key: String) {
        map.remove(key)
    }
}
