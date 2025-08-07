import os
import logging
from flask import Flask, render_template, request, jsonify
from ldap3 import Server, Connection, ALL, MODIFY_REPLACE, MODIFY_ADD, MODIFY_DELETE
from ldap3.core.exceptions import LDAPException
import ssl

# Configure logging for debugging
logging.basicConfig(level=logging.DEBUG)

app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "your-secret-key-here")

# Active Directory Configuration
# IMPORTANT: Replace these with your actual AD server details or set environment variables
AD_CONFIG = {
    'server': os.getenv('AD_SERVER', 'seu_dc.dominio.local'),  # Replace with your DC hostname
    'port': int(os.getenv('AD_PORT', '636')),  # 636 for LDAPS, 389 for LDAP
    'use_ssl': os.getenv('AD_USE_SSL', 'true').lower() == 'true',
    'bind_user': os.getenv('AD_BIND_USER', 'CN=service_account,OU=Service Accounts,DC=dominio,DC=local'),  # Service account DN
    'bind_password': os.getenv('AD_BIND_PASSWORD', 'your_service_account_password'),  # Service account password
    'search_base': os.getenv('AD_SEARCH_BASE', 'DC=dominio,DC=local')  # Your domain's search base
}

def get_ad_connection():
    """
    Establish a secure connection to Active Directory
    Returns: Connection object or None if failed
    """
    try:
        # Create server object with SSL/TLS support
        server = Server(
            AD_CONFIG['server'], 
            port=AD_CONFIG['port'], 
            use_ssl=AD_CONFIG['use_ssl'],
            get_info=ALL,
            tls=ssl.create_default_context() if AD_CONFIG['use_ssl'] else None
        )
        
        # Create connection
        conn = Connection(
            server,
            user=AD_CONFIG['bind_user'],
            password=AD_CONFIG['bind_password'],
            auto_bind=True,
            raise_exceptions=True
        )
        
        logging.debug("Successfully connected to Active Directory")
        return conn
        
    except LDAPException as e:
        logging.error(f"LDAP Connection Error: {str(e)}")
        return None
    except Exception as e:
        logging.error(f"General Connection Error: {str(e)}")
        return None

def search_user(samaccountname):
    """
    Search for a user by sAMAccountName
    Returns: User data dictionary or None
    """
    conn = get_ad_connection()
    if not conn:
        return None
    
    try:
        # Search for user
        search_filter = f"(&(objectClass=user)(sAMAccountName={samaccountname}))"
        attributes = ['displayName', 'mail', 'userAccountControl', 'memberOf', 'distinguishedName']
        
        conn.search(
            search_base=AD_CONFIG['search_base'],
            search_filter=search_filter,
            attributes=attributes
        )
        
        if len(conn.entries) == 0:
            return None
        
        user_entry = conn.entries[0]
        
        # Check if account is disabled (userAccountControl & 2)
        uac = int(user_entry.userAccountControl.value) if user_entry.userAccountControl else 0
        is_disabled = bool(uac & 2)
        
        # Extract groups (only distribution groups)
        groups = []
        if user_entry.memberOf:
            for group_dn in user_entry.memberOf:
                # Extract group name from DN
                group_name = group_dn.split(',')[0].replace('CN=', '')
                groups.append({
                    'name': group_name,
                    'dn': group_dn
                })
        
        user_data = {
            'displayName': str(user_entry.displayName) if user_entry.displayName else 'N/A',
            'mail': str(user_entry.mail) if user_entry.mail else 'N/A',
            'samAccountName': samaccountname,
            'distinguishedName': str(user_entry.distinguishedName),
            'isDisabled': is_disabled,
            'status': 'Desabilitada' if is_disabled else 'Habilitada',
            'groups': groups
        }
        
        logging.debug(f"User found: {user_data}")
        return user_data
        
    except LDAPException as e:
        logging.error(f"LDAP Search Error: {str(e)}")
        return None
    except Exception as e:
        logging.error(f"General Search Error: {str(e)}")
        return None
    finally:
        if conn:
            conn.unbind()

def toggle_user_account(user_dn, current_disabled_status):
    """
    Enable or disable a user account
    Returns: (success: bool, message: str)
    """
    conn = get_ad_connection()
    if not conn:
        return False, "Erro de conexão com Active Directory"
    
    try:
        # Get current userAccountControl
        conn.search(user_dn, '(objectClass=user)', attributes=['userAccountControl'])
        if len(conn.entries) == 0:
            return False, "Usuário não encontrado"
        
        current_uac = int(conn.entries[0].userAccountControl.value)
        
        # Toggle disabled flag (bit 2)
        if current_disabled_status:
            # Enable account (remove disabled flag)
            new_uac = current_uac & ~2
            action = "habilitado"
        else:
            # Disable account (add disabled flag)
            new_uac = current_uac | 2
            action = "desabilitado"
        
        # Modify the account
        changes = {'userAccountControl': [(MODIFY_REPLACE, [str(new_uac)])]}
        success = conn.modify(user_dn, changes)
        
        if success:
            return True, f"Usuário {action} com sucesso"
        else:
            return False, f"Erro ao modificar usuário: {conn.result['description']}"
        
    except LDAPException as e:
        logging.error(f"LDAP Modify Error: {str(e)}")
        return False, f"Erro LDAP: {str(e)}"
    except Exception as e:
        logging.error(f"General Modify Error: {str(e)}")
        return False, f"Erro geral: {str(e)}"
    finally:
        if conn:
            conn.unbind()

def remove_user_from_group(user_dn, group_dn):
    """
    Remove user from a group
    Returns: (success: bool, message: str)
    """
    conn = get_ad_connection()
    if not conn:
        return False, "Erro de conexão com Active Directory"
    
    try:
        # Remove user from group by modifying group's member attribute
        changes = {'member': [(MODIFY_DELETE, [user_dn])]}
        success = conn.modify(group_dn, changes)
        
        if success:
            group_name = group_dn.split(',')[0].replace('CN=', '')
            return True, f"Usuário removido do grupo '{group_name}' com sucesso"
        else:
            return False, f"Erro ao remover usuário do grupo: {conn.result['description']}"
        
    except LDAPException as e:
        logging.error(f"LDAP Remove Group Error: {str(e)}")
        return False, f"Erro LDAP: {str(e)}"
    except Exception as e:
        logging.error(f"General Remove Group Error: {str(e)}")
        return False, f"Erro geral: {str(e)}"
    finally:
        if conn:
            conn.unbind()

def add_user_to_group(user_dn, group_name):
    """
    Add user to a group
    Returns: (success: bool, message: str)
    """
    conn = get_ad_connection()
    if not conn:
        return False, "Erro de conexão com Active Directory"
    
    try:
        # Search for the group
        search_filter = f"(&(objectClass=group)(CN={group_name}))"
        conn.search(
            search_base=AD_CONFIG['search_base'],
            search_filter=search_filter,
            attributes=['distinguishedName']
        )
        
        if len(conn.entries) == 0:
            return False, f"Grupo '{group_name}' não encontrado"
        
        group_dn = str(conn.entries[0].distinguishedName)
        
        # Add user to group by modifying group's member attribute
        changes = {'member': [(MODIFY_ADD, [user_dn])]}
        success = conn.modify(group_dn, changes)
        
        if success:
            return True, f"Usuário adicionado ao grupo '{group_name}' com sucesso"
        else:
            error_msg = conn.result.get('description', 'Erro desconhecido')
            if 'already exists' in error_msg.lower():
                return False, f"Usuário já é membro do grupo '{group_name}'"
            return False, f"Erro ao adicionar usuário ao grupo: {error_msg}"
        
    except LDAPException as e:
        logging.error(f"LDAP Add Group Error: {str(e)}")
        return False, f"Erro LDAP: {str(e)}"
    except Exception as e:
        logging.error(f"General Add Group Error: {str(e)}")
        return False, f"Erro geral: {str(e)}"
    finally:
        if conn:
            conn.unbind()

@app.route('/')
def index():
    """Main page"""
    return render_template('index.html')

@app.route('/search_user', methods=['POST'])
def search_user_endpoint():
    """Search for a user and return user info"""
    samaccountname = request.form.get('username', '').strip()
    
    if not samaccountname:
        return '<div class="alert alert-warning">Por favor, insira um nome de usuário</div>'
    
    user_data = search_user(samaccountname)
    
    if not user_data:
        return '<div class="alert alert-danger">Usuário não encontrado</div>'
    
    # Return user info HTML
    return render_template('user_info.html', user=user_data)

@app.route('/toggle_account', methods=['POST'])
def toggle_account_endpoint():
    """Toggle user account status"""
    user_dn = request.form.get('user_dn')
    is_disabled = request.form.get('is_disabled') == 'true'
    samaccountname = request.form.get('samaccountname')
    
    success, message = toggle_user_account(user_dn, is_disabled)
    
    if success:
        # Refresh user data and return updated info
        user_data = search_user(samaccountname)
        if user_data:
            return render_template('user_info.html', user=user_data, message=message, message_type='success')
    
    return f'<div class="alert alert-danger">{message}</div>'

@app.route('/remove_from_group', methods=['POST'])
def remove_from_group_endpoint():
    """Remove user from group"""
    user_dn = request.form.get('user_dn')
    group_dn = request.form.get('group_dn')
    samaccountname = request.form.get('samaccountname')
    
    success, message = remove_user_from_group(user_dn, group_dn)
    
    if success:
        # Refresh user data and return updated info
        user_data = search_user(samaccountname)
        if user_data:
            return render_template('user_info.html', user=user_data, message=message, message_type='success')
    
    return f'<div class="alert alert-danger">{message}</div>'

@app.route('/add_to_group', methods=['POST'])
def add_to_group_endpoint():
    """Add user to group"""
    user_dn = request.form.get('user_dn')
    group_name = request.form.get('group_name', '').strip()
    samaccountname = request.form.get('samaccountname')
    
    if not group_name:
        return '<div class="alert alert-warning">Por favor, insira o nome do grupo</div>'
    
    success, message = add_user_to_group(user_dn, group_name)
    
    if success:
        # Refresh user data and return updated info
        user_data = search_user(samaccountname)
        if user_data:
            return render_template('user_info.html', user=user_data, message=message, message_type='success')
    
    return f'<div class="alert alert-danger">{message}</div>'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
