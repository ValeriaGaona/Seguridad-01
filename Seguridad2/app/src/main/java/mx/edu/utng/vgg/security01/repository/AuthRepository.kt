package mx.edu.utng.vgg.security01.repository // Se mantiene tu package name

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import mx.edu.utng.vgg.security01.models.LoginRequest
import mx.edu.utng.vgg.security01.models.User
import mx.edu.utng.vgg.security01.network.MockApiService
import mx.edu.utng.vgg.security01.network.RetrofitClient
import mx.edu.utng.vgg.security01.security.SecureStorage

/**
 * Repositorio de Autenticación
 * ... (explicación del patrón)
 */
class AuthRepository(context: Context) {

    private val secureStorage = SecureStorage(context)

    // --- MODIFICACIÓN 1: Comentar la API real ---
    // [cite: 2334, 2335]
    // private val apiService = RetrofitClient.apiService
    // --- Fin Modificación 1 ---

    companion object {
        private const val TAG = "AuthRepository"

        // --- MODIFICACIÓN 2: Agregar la bandera USE_MOCK_API ---
        // [cite: 2338]
        private const val USE_MOCK_API = true  // ⚠️ CAMBIAR A FALSE EN PRODUCCIÓN
        // --- Fin Modificación 2 ---
    }

    /**
     * Realiza el login del usuario
     * ... (proceso paso a paso)
     */
    suspend fun login(email: String, password: String): Result<User> {
        return withContext(Dispatchers.IO) {
            try {
                // Validación básica
                if (email.isBlank() || password.isBlank()) {
                    return@withContext Result.failure(
                        Exception("El email y la contraseña son obligatorios")
                    )
                }

                // Validación de formato de email
                if (!android.util.Patterns.EMAIL_ADDRESS.matcher(email).matches()) {
                    return@withContext Result.failure(
                        Exception("El formato del email no es válido")
                    )
                }

                Log.d(TAG, "Intentando login para usuario: $email")
                // NUNCA: Log.d(TAG, "Password: $password") ❌

                // Creamos la petición
                val loginRequest = LoginRequest(email, password)

                // --- MODIFICACIÓN 3: Usar MOCK para la llamada de login ---
                // [cite: 2355, 2356, 2357, 2358, 2359]
                Log.d(TAG, "Usando MOCK API: $USE_MOCK_API")
                val response = if (USE_MOCK_API) {
                    MockApiService.login(loginRequest) // Llama al servicio simulado
                } else {
                    RetrofitClient.apiService.login(loginRequest) // Llama al servicio real
                }
                // --- Fin Modificación 3 ---

                // Verificamos la respuesta
                if (response.isSuccessful) {
                    val loginResponse = response.body()

                    if (loginResponse?.success == true && loginResponse.user != null) {
                        // Login exitoso - guardamos la sesión
                        val user = loginResponse.user
                        secureStorage.saveUserSession(user)

                        Log.d(TAG, "Login exitoso para: $email")
                        Result.success(user)
                    } else {
                        Log.w(TAG, "Login fallido: ${loginResponse?.message}")
                        Result.failure(
                            Exception(loginResponse?.message ?: "Error en el login")
                        )
                    }
                } else {
                    // Error HTTP
                    val errorMessage = when (response.code()) {
                        401 -> "Credenciales incorrectas"
                        404 -> "Servicio no disponible"
                        500 -> "Error en el servidor"
                        else -> "Error de conexión: ${response.code()}"
                    }
                    Log.e(TAG, "Error HTTP: ${response.code()}")
                    Result.failure(Exception(errorMessage))
                }

            } catch (e: Exception) {
                // Capturamos cualquier error inesperado
                Log.e(TAG, "Excepción en login", e)
                Result.failure(
                    Exception("Error de conexión: ${e.localizedMessage}")
                )
            }
        }
    }

    /**
     * Verifica si hay una sesión activa guardada localmente
     */
    fun isLoggedIn(): Boolean {
        return secureStorage.isLoggedIn()
    }

    /**
     * Obtiene los datos del usuario actual
     */
    fun getCurrentUser(): User? {
        return secureStorage.getUserData()
    }

    /**
     * Valida el token con el servidor
     * Útil para verificar si la sesión sigue siendo válida
     */
    suspend fun validateToken(): Result<Boolean> {
        return withContext(Dispatchers.IO) {
            try {
                val token = secureStorage.getToken()

                if (token == null) {
                    return@withContext Result.success(false)
                }

                // --- MODIFICACIÓN 4: Usar MOCK para la llamada de validateToken ---
                // [cite: 2393]
                val response = if (USE_MOCK_API) {
                    MockApiService.validateToken("Bearer $token")
                } else {
                    RetrofitClient.apiService.validateToken("Bearer $token")
                }
                // --- Fin Modificación 4 ---

                if (response.isSuccessful && response.body()?.success == true) {
                    // Token válido, actualizamos timestamp
                    secureStorage.updateSessionTimestamp()
                    Result.success(true)
                } else {
                    // Token inválido, limpiamos sesión
                    logout()
                    Result.success(false)
                }

            } catch (e: Exception) {
                Log.e(TAG, "Error validando token", e)
                Result.failure(e)
            }
        }
    }

    /**
     * Cierra la sesión del usuario
     * ... (importancia de limpiar)
     */
    suspend fun logout(): Result<Boolean> {
        return withContext(Dispatchers.IO) {
            try {
                val token = secureStorage.getToken()

                // Intentamos cerrar sesión en el servidor
                if (token != null) {
                    try {
                        // --- MODIFICACIÓN 5: Usar MOCK para la llamada de logout ---
                        // [cite: 2393]
                        if (USE_MOCK_API) {
                            MockApiService.logout("Bearer $token")
                        } else {
                            RetrofitClient.apiService.logout("Bearer $token")
                        }
                        // --- Fin Modificación 5 ---
                        Log.d(TAG, "Sesión cerrada en el servidor")
                    } catch (e: Exception) {
                        // Si falla, continuamos cerrando sesión local
                        Log.w(TAG, "No se pudo cerrar sesión en servidor", e)
                    }
                }

                // Limpiamos datos locales SIEMPRE
                secureStorage.clearSession()
                Log.d(TAG, "Sesión local limpiada")

                Result.success(true)

            } catch (e: Exception) {
                Log.e(TAG, "Error en logout", e)
                // Aún así limpiamos local
                secureStorage.clearSession()
                Result.failure(e)
            }
        }
    }

    /**
     * Actualiza el timestamp de actividad del usuario
     * Llamar en eventos importantes de la app
     */
    fun updateActivity() {
        secureStorage.updateSessionTimestamp()
    }
}