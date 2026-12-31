package com.deartex.spring;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Minimal standalone demo app: run with {@code mvn spring-boot:run}. */
@SpringBootApplication
@RestController
public class DeartexApplication {
    public static void main(String[] args) {
        SpringApplication.run(DeartexApplication.class, args);
    }

    @GetMapping(value = "/", produces = "text/html; charset=utf-8")
    public String index() {
        return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<title>Deartex Spring Boot demo</title></head><body>"
                + "<h1>Deartex Spring Boot</h1><p>Standalone Java defense, no Node.js required.</p>"
                + "</body></html>";
    }

    @GetMapping(value = "/health", produces = "application/json")
    public String health() {
        return "{\"status\":\"ok\"}";
    }
}
