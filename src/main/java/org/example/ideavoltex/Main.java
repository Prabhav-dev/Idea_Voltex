package org.example.ideavoltex;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the Idea Voltex Secure Transaction System.
 */
@SpringBootApplication
public class Main {

    /**
     * Bootstraps the application.
     * Starts the dependency injection container and scans for components,
     * including Controllers, Services, and Cryptographic Utilities.
     */
    public static void main(String[] args) {
        SpringApplication.run(Main.class, args);
    }
}