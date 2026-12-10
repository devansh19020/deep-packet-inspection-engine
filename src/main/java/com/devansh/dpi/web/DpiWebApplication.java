package com.devansh.dpi.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/** Web entry point: serves the demo frontend and the analysis API. */
@SpringBootApplication
@ConfigurationPropertiesScan
public class DpiWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(DpiWebApplication.class, args);
    }
}
