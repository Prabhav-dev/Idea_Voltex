package org.example.ideavoltex.config;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.mongodb.MongoDatabaseFactory;
import org.springframework.data.mongodb.MongoTransactionManager;

/**
 * Enables ACID multi-document MongoDB transactions when running against
 * a replica set (e.g. MongoDB Atlas).
 */
@Configuration
public class MongoConfig {

    @Bean
    @ConditionalOnProperty(name = "voltex.mongo.transactions-enabled", havingValue = "true")
    public MongoTransactionManager transactionManager(MongoDatabaseFactory dbFactory) {
        return new MongoTransactionManager(dbFactory);
    }
}
