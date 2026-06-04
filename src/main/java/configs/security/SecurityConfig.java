package configs.security;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Security configuration class for the application.
 * This class sets up the security filter chain, defining the authentication and authorization rules
 * for the application
 *
 * @author caito
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final AuthenticationProvider authenticationProvider;

    /**
     * Configures the security filter chain for the application.
     *
     * @param http the HttpSecurity object to configure
     * @return the configured SecurityFilterChain
     * @throws Exception if an error occurs during configuration
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(req -> req
                        // Endpoints públicos - Swagger UI y documentación
                        .requestMatchers(
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/swagger-ui/index.html",
                                "/v3/api-docs/**",
                                "/v3/api-docs.yaml",
                                "/api-docs/**",
                                "/webjars/**",
                                "/favicon.ico"
                        ).permitAll()

                        // Endpoints de autenticación
                        .requestMatchers("/auth/**").permitAll()


                        // Endpoints que requieren autenticación básica
                        .requestMatchers("/topics/**").hasAnyRole("USER", "ADMIN")
                        .requestMatchers("/comments/**").hasAnyRole("USER", "ADMIN")

                        // Endpoints solo para administradores
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .requestMatchers("/actuator/shutdown").hasRole("ADMIN")

                        // Cualquier otra petición requiere autenticación
                        .anyRequest().authenticated()
                )
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .authenticationProvider(authenticationProvider);
//                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
//                .logout(logout -> logout
//                        .logoutUrl("/auth/logout")
//                        .addLogoutHandler(logoutHandler)
//                        .logoutSuccessHandler(
//                                (request, response, authentication) ->
//                                        SecurityContextHolder.clearContext()
//                        )


        return http.build();
    }

}
