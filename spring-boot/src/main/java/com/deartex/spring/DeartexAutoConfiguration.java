package com.deartex.spring;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.beans.factory.ObjectProvider;

/**
 * Auto-configuration registering Deartex properties, core and servlet filter.
 * Activated automatically when {@code deartex-spring-boot} is on the classpath.
 */
@AutoConfiguration
@EnableConfigurationProperties(DeartexProperties.class)
@ConditionalOnProperty(prefix = "deartex", name = "enabled", havingValue = "true", matchIfMissing = true)
public class DeartexAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(DeartexCore.class)
    public DeartexCore deartexCore(DeartexProperties properties,
                                   ObjectProvider<DeartexCore.Database> databaseProvider) {
        DeartexCore core = new DeartexCore(properties);
        databaseProvider.ifAvailable(core::setDatabase);
        return core;
    }

    @Bean
    @ConditionalOnMissingBean(DeartexFilter.class)
    public DeartexFilter deartexFilter(DeartexCore core) {
        return new DeartexFilter(core);
    }

    @Bean
    public FilterRegistrationBean<DeartexFilter> deartexFilterRegistration(DeartexFilter filter) {
        FilterRegistrationBean<DeartexFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        registration.addUrlPatterns("/*");
        registration.setName("deartexFilter");
        return registration;
    }
}
