package org.example.ideavoltex.repository;

import org.example.ideavoltex.model.User;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface UserRepository extends MongoRepository<User, String> {

    Optional<User> findByBlindIndex(String blindIndex);

    Optional<User> findByAccountBlindIndex(String accountBlindIndex);
}
