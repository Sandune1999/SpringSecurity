package com.micro_yt.SpringSecurity.config;

import com.micro_yt.SpringSecurity.service.JWTService;
import com.micro_yt.SpringSecurity.service.MyUserDetailsService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class JwtFilter extends OncePerRequestFilter {

    @Autowired
    private JWTService jwtService;

    @Autowired
    ApplicationContext context;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String path = request.getServletPath();
        if (path.equals("/login") || path.equals("/register")) {
            filterChain.doFilter(request, response);
            return;
        }

        // Otherwise, JWT validation logic...


        //Bearer haksfhejrou3472987398uhfwjeiu293ipo

        String authHeader = request.getHeader("Authorization");
        String token = null;
        String username = null;

        //as token will have "Bearer hakjsdiwy18923dhskehk"
        if(authHeader != null && authHeader.startsWith("Bearer ")) {
            token = authHeader.substring(7);
            username = jwtService.extractUserName(token);
        }

        //username should not be null and user should not be authenticated earlier
        if(username != null && SecurityContextHolder.getContext().getAuthentication() == null) {

            //as token sould be validated along with the username from whom request is coming should be present in DB
            UserDetails userDetails = context.getBean(MyUserDetailsService.class).loadUserByUsername(username);

            //first it will get validated then
            if(jwtService.validateToken(token, userDetails)) {
                //then it is passed to next filter chain i.e., UsernamePasswordAuthenticationFilter then, it will have token so:-
                UsernamePasswordAuthenticationToken authToken =
                        new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());

                //since authToken now know about token, but it doesn't know about request object which is having lot-of data
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                //Now when authToken is ready, now we have set this details in the context
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }

        filterChain.doFilter(request, response);
    }
}
