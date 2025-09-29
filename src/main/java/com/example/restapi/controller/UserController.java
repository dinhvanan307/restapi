package com.example.restapi.controller;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import com.example.restapi.config.JwtUtil;
import com.example.restapi.entity.User;
import com.example.restapi.repository.UserRepository;

import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/users")
@RequiredArgsConstructor
public class UserController {

    private final UserRepository userRepo;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;

    private String getTokenFromHeader(String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing or invalid Authorization header");
        }
        return authHeader.substring(7);
    }

    private User getCurrentUser(String authHeader) {
        String token = getTokenFromHeader(authHeader);
        String username = jwtUtil.extractUsername(token);
        return userRepo.findByUsername(username)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "User not found"));
    }

    private void requireAdmin(String authHeader) {
        String token = getTokenFromHeader(authHeader);
        String role = jwtUtil.extractRole(token);
        if (!"ADMIN".equals(role)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Admin role required");
        }
    }

    @GetMapping
    public List<User> getAllUsers(@RequestHeader("Authorization") String authHeader) {
        requireAdmin(authHeader); // chỉ admin
        List<User> list = userRepo.findAll();
        list.forEach(u -> u.setPassword(null));
        return list;
    }

    @GetMapping("/{id}")
    public User getUserById(@RequestHeader("Authorization") String authHeader, @PathVariable Long id) {
        User requester = getCurrentUser(authHeader);
        User target = userRepo.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));

        if (!"ADMIN".equals(requester.getRole()) && !requester.getId().equals(target.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not allowed");
        }

        target.setPassword(null);
        return target;
    }

    @PutMapping("/{id}")
    public User updateUser(@RequestHeader("Authorization") String authHeader,
                           @PathVariable Long id,
                           @RequestBody User body) {
        User requester = getCurrentUser(authHeader);
        User existing = userRepo.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));

        if (!"ADMIN".equals(requester.getRole()) && !requester.getId().equals(existing.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not allowed");
        }

        if (body.getUsername() != null) existing.setUsername(body.getUsername());
        if (body.getPassword() != null && !body.getPassword().isBlank()) {
            existing.setPassword(passwordEncoder.encode(body.getPassword()));
        }
        if (body.getRole() != null && "ADMIN".equals(requester.getRole())) {
            existing.setRole(body.getRole());
        }

        User saved = userRepo.save(existing);
        saved.setPassword(null);
        return saved;
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteUser(@RequestHeader("Authorization") String authHeader,
                                           @PathVariable Long id) {
        requireAdmin(authHeader); // chỉ admin
        if (!userRepo.existsById(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found");
        }
        userRepo.deleteById(id);
        return ResponseEntity.noContent().build();
    }
}
