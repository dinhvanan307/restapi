package com.example.restapi.controller;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import com.example.restapi.config.JwtUtil;
import com.example.restapi.entity.Blog;
import com.example.restapi.entity.User;
import com.example.restapi.repository.BlogRepository;
import com.example.restapi.repository.UserRepository;

import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/blogs")
@RequiredArgsConstructor
public class BlogController {

    private final BlogRepository blogRepo;
    private final UserRepository userRepo;
    private final JwtUtil jwtUtil;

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

    @GetMapping
    public List<Blog> getBlogs(@RequestHeader("Authorization") String authHeader) {
        User requester = getCurrentUser(authHeader);
        if ("ADMIN".equals(requester.getRole())) {
            List<Blog> all = blogRepo.findAll();
            all.forEach(b -> { if (b.getUser() != null) b.getUser().setPassword(null); });
            return all;
        } else {
            List<Blog> my = blogRepo.findByUserId(requester.getId());
            my.forEach(b -> { if (b.getUser() != null) b.getUser().setPassword(null); });
            return my;
        }
    }

    @PostMapping
    public Blog createBlog(@RequestHeader("Authorization") String authHeader,
                           @RequestBody Blog blog) {
        User requester = getCurrentUser(authHeader);
        blog.setUser(requester);
        Blog saved = blogRepo.save(blog);
        if (saved.getUser() != null) saved.getUser().setPassword(null);
        return saved;
    }

    @GetMapping("/{id}")
    public Blog getBlogById(@RequestHeader("Authorization") String authHeader,
                            @PathVariable Long id) {
        User requester = getCurrentUser(authHeader);
        Blog blog = blogRepo.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Blog not found"));

        if (!"ADMIN".equals(requester.getRole()) && !blog.getUser().getId().equals(requester.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not allowed");
        }

        if (blog.getUser() != null) blog.getUser().setPassword(null);
        return blog;
    }

    @PutMapping("/{id}")
    public Blog updateBlog(@RequestHeader("Authorization") String authHeader,
                           @PathVariable Long id,
                           @RequestBody Blog body) {
        User requester = getCurrentUser(authHeader);
        Blog existing = blogRepo.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Blog not found"));

        if (!"ADMIN".equals(requester.getRole()) && !existing.getUser().getId().equals(requester.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not allowed");
        }

        if (body.getTitle() != null) existing.setTitle(body.getTitle());
        if (body.getContent() != null) existing.setContent(body.getContent());

        Blog saved = blogRepo.save(existing);
        if (saved.getUser() != null) saved.getUser().setPassword(null);
        return saved;
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteBlog(@RequestHeader("Authorization") String authHeader,
                                           @PathVariable Long id) {
        User requester = getCurrentUser(authHeader);
        Blog existing = blogRepo.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Blog not found"));

        if (!"ADMIN".equals(requester.getRole()) && !existing.getUser().getId().equals(requester.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not allowed");
        }

        blogRepo.delete(existing);
        return ResponseEntity.noContent().build();
    }
}
