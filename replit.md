# Active Directory User Management Portal

## Overview

This is a web-based Active Directory (AD) management portal designed for HR departments to manage user accounts and group memberships. The application provides a simple interface for searching users, viewing their details, enabling/disabling accounts, and managing group memberships. Built with Flask backend and HTMX-powered frontend, it offers a modern single-page application experience without complex JavaScript frameworks.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Frontend Architecture
- **Single Page Application (SPA)**: Uses HTMX for dynamic content loading without full page refreshes
- **UI Framework**: Bootstrap 5 with dark theme for consistent styling and responsive design
- **Progressive Enhancement**: Server-rendered HTML templates with HTMX for interactivity
- **Template Engine**: Jinja2 templates for server-side rendering with modular components

### Backend Architecture
- **Web Framework**: Flask with minimal configuration for lightweight HTTP server
- **LDAP Integration**: ldap3 library for secure Active Directory communication
- **Session Management**: Flask sessions with configurable secret key
- **Error Handling**: Comprehensive exception handling for LDAP operations
- **Logging**: Built-in logging for debugging and monitoring

### Authentication & Authorization
- **Service Account Model**: Uses dedicated AD service account for LDAP operations
- **Secure Connections**: SSL/TLS encryption for AD communication (LDAPS on port 636)
- **Connection Pooling**: Session-based AD connections with proper cleanup

### Data Management
- **Real-time Data**: Direct queries to Active Directory without local caching
- **User Attributes**: Manages displayName, mail, sAMAccountName, and account status
- **Group Management**: Read/write operations for distribution group memberships

## External Dependencies

### Active Directory Services
- **LDAP Server**: Corporate Active Directory domain controller
- **Service Account**: Dedicated AD account with user management permissions
- **SSL/TLS**: Secure LDAP connections on port 636

### Python Libraries
- **Flask**: Web application framework
- **ldap3**: LDAP client for Active Directory integration
- **Jinja2**: Template engine (included with Flask)

### Frontend Libraries
- **Bootstrap 5**: CSS framework with dark theme variant
- **HTMX**: JavaScript library for AJAX interactions
- **Font Awesome**: Icon library for UI elements

### Environment Configuration
- **Environment Variables**: AD server details, credentials, and connection parameters
- **SSL Context**: Python ssl module for secure connections
- **Logging Framework**: Python built-in logging for application monitoring