#!/bin/bash
# UpdateTomcatUserUnix.sh
# Patch and update all Tomcat users with secure password hashes and update server.xml CredentialHandler
#
# - Automatically creates a timestamped backup of both server.xml and tomcat-users.xml before any changes.
# - Logs actions to /tmp/TomcatManager.log and prints to console.
# - Usage: sudo ./UpdateTomcatUserUnix.sh [optional-custom-conf-path]
#
# Example output:
#   2025-06-26 16:51:37,Created backup: /opt/tomcat/conf/server.xml.bak.20250626165137
#   ...
#   2025-06-26 16:51:37,Created backup: /opt/tomcat/conf/tomcat-users.xml.bak.20250626165137
#   ...
#
# See README.md for more details.

set -euo pipefail

# --- Config ---
LOG_DIR="/tmp"
LOG_FILE_PATH="$LOG_DIR/TomcatManager.log"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
HOSTNAME=$(hostname)

# --- Helper Functions ---
log() {
    local msg="$1"
    # Double embedded quotes so the CSV record stays a single field (RFC 4180).
    local escaped="${msg//\"/\"\"}"
    echo "$TIMESTAMP,\"$escaped\"" | tee -a "$LOG_FILE_PATH" >&2
}

error_exit() {
    log "ERROR: $1"
    exit 1
}

backup_file() {
    local file="$1"
    if [ -f "$file" ]; then
        local backup="${file}.bak.$(date +%Y%m%d%H%M%S)"
        cp "$file" "$backup"
        log "Created backup: $backup"
    fi
}

# --- 1. Detect Tomcat version ---
detect_tomcat_version() {
    local tomcat_home="$1"
    local version_file="${tomcat_home}/RELEASE-NOTES"
    local catalina_jar="${tomcat_home}/lib/catalina.jar"
    local version="unknown"
    local full_version=""

    # Method 1: Check RELEASE-NOTES
    if [ -f "$version_file" ]; then
        log "Checking RELEASE-NOTES for version..."
        version_line=$(grep "Apache Tomcat Version" "$version_file" | head -n 1)
        if [[ "$version_line" =~ Apache\ Tomcat\ Version\ ([0-9]+\.[0-9]+\.[0-9]+) ]]; then
            full_version="${BASH_REMATCH[1]}"
            case "$full_version" in
                7.0.*) version="7.0" ;;
                8.0.*) version="8.0" ;;
                8.5.*) version="8.5" ;;
                9.0.*) version="9.0" ;;
                10.0.*) version="10.0" ;;
                10.1.*) version="10.1" ;;
            esac
            log "Version found in RELEASE-NOTES: $full_version ($version)"
        else
            log "No version found in RELEASE-NOTES"
        fi
    else
        log "RELEASE-NOTES not found at $version_file"
    fi

    # Method 2: Check directory name
    if [ "$version" = "unknown" ]; then
        log "Checking directory name for version..."
        tomcat_home_lower=$(echo "$tomcat_home" | tr '[:upper:]' '[:lower:]')
        case "$tomcat_home_lower" in
            *tomcat7*) version="7.0" ;;
            *tomcat8.5*) version="8.5" ;;
            *tomcat8*) version="8.0" ;;
            *tomcat9*) version="9.0" ;;
            *tomcat10.1*) version="10.1" ;;
            *tomcat10*) version="10.0" ;;
        esac
        [ "$version" != "unknown" ] && log "Version inferred from directory: $version"
    fi

    # Method 3: Check catalina.jar manifest
    if [ "$version" = "unknown" ] && [ -f "$catalina_jar" ] && command -v unzip >/dev/null; then
        log "Checking catalina.jar manifest for version..."
        manifest_version=$(unzip -p "$catalina_jar" META-INF/MANIFEST.MF 2>/dev/null | grep "Implementation-Version" | sed -n 's/.*Implementation-Version: \([0-9]\+\.[0-9]\+\.[0-9]\+\).*/\1/p')
        if [ -n "$manifest_version" ]; then
            case "$manifest_version" in
                7.0.*) version="7.0" ;;
                8.0.*) version="8.0" ;;
                8.5.*) version="8.5" ;;
                9.0.*) version="9.0" ;;
                10.0.*) version="10.0" ;;
                10.1.*) version="10.1" ;;
            esac
            log "Version found in catalina.jar manifest: $manifest_version ($version)"
        else
            log "No version found in catalina.jar manifest"
        fi
    elif [ ! -f "$catalina_jar" ]; then
        log "catalina.jar not found at $catalina_jar"
    fi

    # Fallback: Error if version is unknown - fail explicitly instead of defaulting
    if [ "$version" = "unknown" ]; then
        log "ERROR: Could not determine Tomcat version at $tomcat_home."
        log "Please specify version via -v/--version flag or --custom-conf argument."
        return 1
    fi

    echo "$version"
}

# --- 2. Generate password hash ---
generate_hash() {
    local bin_dir="$1"; local password="$2"; local version="$3"
    local digest="$bin_dir/digest.sh"
    if [ ! -x "$digest" ]; then
        echo "ERROR: digest.sh not found or not executable at $digest" >&2
        exit 1
    fi
    local algo iterations salt
    case "$version" in
        7.0) algo="SHA-256";;
        8.5) algo="SHA-512"; iterations="-i 10000"; salt="-s 16";;
        9.0|10.0|10.1) algo="PBKDF2WithHmacSHA512"; iterations="-i 10000"; salt="-s 16";;
        *) algo="SHA-512"; iterations="-i 10000"; salt="-s 16";;
    esac

    # SECURITY: Execute directly without command substitution or 'eval'.
    # Password is passed as a safe argument.
    local hash
    hash=$("$digest" -a "$algo" ${iterations:+$iterations} ${salt:+$salt} "$password" 2>/dev/null | grep -o '[0-9a-fA-F:]*$')
    if [ -z "$hash" ]; then error_exit "Failed to generate hash for $password"; fi
    echo "$hash"
}

# --- 3. Print all users and their password type ---
# Classify a stored password the same way the audit script does:
# 32-char hex -> MD5, 40 -> SHA1, 64 -> SHA256, 128 -> SHA512,
# hash:salt -> salted hash, anything else -> Plaintext.
classify_password() {
    local pw="$1"
    if [[ "$pw" =~ ^[0-9a-fA-F]+$ ]]; then
        case "${#pw}" in
            32) echo "Hash (MD5)" ;;
            40) echo "Hash (SHA1)" ;;
            64) echo "Hash (SHA256)" ;;
            128) echo "Hash (SHA512)" ;;
            *) echo "Hash (unknown)" ;;
        esac
    elif [[ "$pw" =~ ^[0-9a-fA-F]+:[0-9a-fA-F]+$ ]]; then
        echo "Salted Hash"
    else
        echo "Plaintext"
    fi
}

# Weak digests must never be reported as compliant, even though they are
# no longer stored in plaintext.
is_password_compliant() {
    local pw_type="$1"
    case "$pw_type" in
        "Hash (SHA256)"|"Hash (SHA512)"|"Salted Hash") echo "Compliant" ;;
        *) echo "Non-compliant" ;;
    esac
}

# --- 4. Update tomcat-users.xml for all users ---
update_all_users() {
    local users_xml="$1"; local bin_dir="$2"; local version="$3"
    local tmp_xml
    tmp_xml=$(mktemp "${users_xml}.XXXXXX") || { echo "ERROR: cannot create temporary file for $users_xml" >&2; return 1; }
    chmod 600 "$tmp_xml"
    cp "$users_xml" "$tmp_xml"
    local header_printed=0
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    local total_user_count=0
    local updated_count=0
    echo "Attempting to update users in $users_xml"
    # Count all <user ...> entries (not just plaintext)
    total_user_count=$(grep -E '^[[:space:]]*<user ' "$users_xml" | grep -cv '^[[:space:]]*<!--')
    # Read with process substitution so loop variables (updated_count,
    # header_printed) survive: a `grep | while` pipe would run the loop in a
    # subshell and discard every assignment.
    while read -r line; do
        local username
        local pw
        username=$(echo "$line" | sed -n 's/.*username="\([^"]*\)".*/\1/p')
        pw=$(echo "$line" | sed -n 's/.*password="\([^"]*\)".*/\1/p')
        local old_type="Plaintext"
        local new_type compliance
        if [[ "$pw" =~ ^[0-9a-fA-F:]+$ ]]; then
            if [[ "$pw" =~ : ]]; then
                old_type="Salted Hash"
            else
                old_type="Hash"
            fi
        fi
        if [ "$old_type" = "Plaintext" ] && [ -n "$username" ]; then
            if [ $header_printed -eq 0 ]; then
                echo "─────────────────────────────"
                echo " Tomcat User Password Update"
                echo "─────────────────────────────"
                header_printed=1
            fi
            local hash
            hash=$(generate_hash "$bin_dir" "$pw" "$version")
            new_type="Hash"
            if [[ "$hash" =~ : ]]; then
                new_type="Salted Hash"
            fi
            compliance="Compliant"
            echo "✔ Updated user: $username"
            echo "    • Old password:  $pw   (Plaintext, ❌ Non-compliant)"
            echo "    • New password:  $hash   ($new_type, ✅ Compliant)"
            echo
            # Rewrite only this user's password on the matching line. The
            # username is XML data, so it must be escaped before being used
            # in a sed pattern (a name containing |, &, \, or # would
            # otherwise corrupt the file or inject a replacement).
            local esc_user esc_hash
            esc_user=$(printf '%s' "$username" | sed 's/[&/\|\\]/\\&/g')
            esc_hash=$(printf '%s' "$hash" | sed 's/[&/\|\\]/\\&/g')
            sed -i "\\#username=\"$esc_user\"# s#password=\"[^\"]*\"#password=\"$esc_hash\"#" "$tmp_xml"
            updated_count=$((updated_count+1))
        fi
    done < <(grep -E '^[[:space:]]*<user ' "$users_xml" | grep -v '^[[:space:]]*<!--')
    mv "$tmp_xml" "$users_xml"
    if [ "$total_user_count" -eq 0 ]; then
        echo "─────────────────────────────"
        echo " Tomcat User Password Update"
        echo "─────────────────────────────"
        echo "No <user ...> entries found in $users_xml."
    elif [ "$updated_count" -eq 0 ]; then
        echo "─────────────────────────────"
        echo " Tomcat User Password Update"
        echo "─────────────────────────────"
        echo "No plaintext user passwords found to update."
    fi
    echo "Finished updating users in $users_xml ($updated_count of $total_user_count updated)"
}

# --- 5. Update server.xml CredentialHandler ---
update_server_xml() {
    local server_xml="$1"; local version="$2"
    local handler=""
    case "$version" in
        7.0)
            handler='<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" algorithm="SHA-256"/>'
            ;;
        8.5)
            handler='<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" algorithm="SHA-512" iterations="10000" saltLength="16"/>'
            ;;
        9.0|10.0|10.1)
            handler='<CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" algorithm="PBKDF2WithHmacSHA512" iterations="10000" saltLength="16" keyLength="256"/>'
            ;;
        *)
            handler='<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" algorithm="SHA-512" iterations="10000" saltLength="16"/>'
            ;;
    esac

    local before_block after_block
    before_block=$(awk '/<CredentialHandler/{flag=1} flag; /\/>/{flag=0}' "$server_xml" | tr '\n' ' ' | sed 's/^ *//;s/ *$//')
    [ -z "$before_block" ] && before_block="(none found)"

    local tmp
    tmp=$(mktemp "${server_xml}.XXXXXX") || { echo "ERROR: cannot create temporary file for $server_xml" >&2; return 1; }
    chmod 600 "$tmp"
    # Remove existing CredentialHandler and insert new one before </Realm>
    awk -v handler="$handler" '
    BEGIN {in_realm=0; handler_printed=0}
    {
        if ($0 ~ /<Realm/) {
            if ($0 ~ /UserDatabaseRealm/) {
                in_realm=1
            }
        }
        if (in_realm == 1) {
            if ($0 ~ /<CredentialHandler/) {
                handler_printed=0
                next  # skip existing handler
            }
            if ($0 ~ /<\/Realm>/) {
                # Print the handler before the closing tag
                if (!handler_printed) {
                    print handler
                    handler_printed=1
                }
                in_realm=0
            }
        }
        print $0
    }
    ' "$server_xml" > "$tmp"
    mv "$tmp" "$server_xml"

    after_block=$(awk '/<CredentialHandler/{flag=1} flag; /\/>/{flag=0}' "$server_xml" | tr '\n' ' ' | sed 's/^ *//;s/ *$//')
    [ -z "$after_block" ] && after_block="(none found)"
    echo "─────────────────────────────"
    echo " Tomcat CredentialHandler Update"
    echo "─────────────────────────────"
    echo "• Before:"
    echo "    $before_block"
    echo "• After:"
    echo "    $after_block"
    if [ "$before_block" != "$after_block" ]; then
        echo "✅ CredentialHandler updated for Tomcat $version."
    else
        if [ "$before_block" = "(none found)" ]; then
            echo "⚠️  No CredentialHandler found or updated."
        else
            echo "No CredentialHandler update needed; already compliant."
        fi
    fi
}

# --- 6. Restart Tomcat ---
# Only stop/start when a Tomcat process is actually running; restarting a
# stopped instance would start it unexpectedly on a production host.
restart_tomcat() {
    local bin_dir="$1"
    if ! pgrep -f "org.apache.catalina.startup.Bootstrap" >/dev/null 2>&1; then
        log "Tomcat is not running; skipping restart."
        return 0
    fi
    log "Restarting Tomcat via catalina.sh."
    "$bin_dir/catalina.sh" stop >/dev/null 2>&1
    sleep 2
    "$bin_dir/catalina.sh" start >/dev/null 2>&1
    log "Tomcat restarted via catalina.sh."
}

# --- 7. Main ---
main() {
    [ "$(id -u)" -eq 0 ] || error_exit "Run as root or with sudo."
    mkdir -p "$LOG_DIR"
    touch "$LOG_FILE_PATH"
    chmod 600 "$LOG_FILE_PATH"
    [ ! -f "$LOG_FILE_PATH" ] && echo "Timestamp,Message" > "$LOG_FILE_PATH"
    local custom_conf_path=""
    if [ $# -ge 1 ]; then
        custom_conf_path="$1"
    fi
    local conf_dir
    conf_dir=$(get_tomcat_config_path "$custom_conf_path")
    local users_xml="$conf_dir/tomcat-users.xml"
    local server_xml="$conf_dir/server.xml"
    local bin_dir=$(dirname "$conf_dir")/bin
    local tomcat_home=$(dirname "$bin_dir")
    local version=$(detect_tomcat_version "$tomcat_home")
    backup_file "$server_xml"
    update_server_xml "$server_xml" "$version"
    backup_file "$users_xml"
    update_all_users "$users_xml" "$bin_dir" "$version"
    print_compliance_summary "$version" "$server_xml" "$users_xml"
    restart_tomcat "$bin_dir" >/dev/null
}

print_compliance_summary() {
    local version="$1"
    local server_xml="$2"
    local users_xml="$3"
    local ch_line
    ch_line=$(awk '/<CredentialHandler/{flag=1} flag; /\/>/{flag=0}' "$server_xml" | tr '\n' ' ')
    local handler algorithm iterations salt_length
    handler=$(echo "$ch_line" | grep -o 'className="[^"]*"' | sed 's/className="\([^\"]*\)"/\1/')
    algorithm=$(echo "$ch_line" | grep -o 'algorithm="[^"]*"' | sed 's/algorithm="\([^\"]*\)"/\1/')
    iterations=$(echo "$ch_line" | grep -o 'iterations="[0-9]*"' | sed 's/iterations="\([0-9]*\)"/\1/')
    salt_length=$(echo "$ch_line" | grep -o 'saltLength="[0-9]*"' | sed 's/saltLength="\([0-9]*\)"/\1/')
    [ -z "$handler" ] && handler="(none)"
    [ -z "$algorithm" ] && algorithm="(none)"
    [ -z "$iterations" ] && iterations="(none)"
    [ -z "$salt_length" ] && salt_length="(none)"
    local ch_compliance="Non-compliant"
    if [ "$version" = "7.0" ]; then
        if [[ "$handler" == *MessageDigestCredentialHandler* && "$algorithm" == "SHA-256" ]]; then
            ch_compliance="Compliant"
        fi
    elif [ "$version" = "8.0" ] || [ "$version" = "8.5" ]; then
        if [[ "$handler" == *MessageDigestCredentialHandler* && "$algorithm" == "SHA-512" && "$iterations" -ge 10000 && "$salt_length" -ge 16 ]]; then
            ch_compliance="Compliant"
        fi
    else # 9.0, 10.0, 10.1
        if [[ "$handler" == *SecretKeyCredentialHandler* && "$algorithm" == *PBKDF2WithHmacSHA512* && "$iterations" -ge 10000 && "$salt_length" -ge 16 ]]; then
            ch_compliance="Compliant"
        fi
    fi
    echo "─────────────────────────────"
    echo " Tomcat User & Credential Audit"
    echo "─────────────────────────────"
    echo "Tomcat Version: $version"
    echo
    echo "CredentialHandler:"
    echo "  Status: $ch_compliance"
    echo "  Handler: $handler"
    echo "  Algorithm: $algorithm"
    echo "  Iterations: $iterations"
    echo "  Salt Length: $salt_length"
    echo
    echo "User Accounts:"
    printf "  %-13s | %-15s | %-15s | %-10s\n" "Username" "Roles" "Password Type" "Compliance"
    printf "  %-13s | %-15s | %-15s | %-10s\n" "-------------" "---------------" "---------------" "-----------"
    grep -E '^[[:space:]]*<user ' "$users_xml" | grep -v '^[[:space:]]*<!--' | while read -r line; do
        local username roles password type compliance
        username=$(echo "$line" | sed -n 's/.*username="\([^"]*\)".*/\1/p')
        roles=$(echo "$line" | sed -n 's/.*roles="\([^"]*\)".*/\1/p')
        password=$(echo "$line" | sed -n 's/.*password="\([^"]*\)".*/\1/p')
        type=$(classify_password "$password")
        compliance=$(is_password_compliant "$type")
        printf "  %-13s | %-15s | %-15s | %-10s\n" "$username" "$roles" "$type" "$compliance"
    done
    echo
    echo "─────────────────────────────"
    echo "All users updated and server.xml patched."
}

get_tomcat_config_path() {
    local custom_conf_path="$1"
    local conf_path=""
    # Check custom path provided as argument
    if [ -n "$custom_conf_path" ]; then
        if [ -d "$custom_conf_path" ] && [ -f "$custom_conf_path/server.xml" ] && [ -f "$custom_conf_path/tomcat-users.xml" ]; then
            conf_path="$custom_conf_path"
        else
            echo "ERROR: Invalid custom configuration path: $custom_conf_path" >&2
            exit 1
        fi
    fi
    # Check CATALINA_BASE
    if [ -z "$conf_path" ] && [ -n "${CATALINA_BASE:-}" ] && [ -d "${CATALINA_BASE}/conf" ] && [ -f "${CATALINA_BASE}/conf/server.xml" ] && [ -f "${CATALINA_BASE}/conf/tomcat-users.xml" ]; then
        conf_path="${CATALINA_BASE}/conf"
    fi
    # Check CATALINA_HOME
    if [ -z "$conf_path" ] && [ -n "${CATALINA_HOME:-}" ] && [ -d "${CATALINA_HOME}/conf" ] && [ -f "${CATALINA_HOME}/conf/server.xml" ] && [ -f "${CATALINA_HOME}/conf/tomcat-users.xml" ]; then
        conf_path="${CATALINA_HOME}/conf"
    fi
    # Check running process
    if [ -z "$conf_path" ]; then
        local tomcat_pid
        tomcat_pid=$(pgrep -f "org.apache.catalina.startup.Bootstrap" 2>/dev/null)
        if [ -n "$tomcat_pid" ]; then
            local proc_args
            proc_args=$(ps -p "$tomcat_pid" -o args 2>/dev/null)
            local catalina_home
            catalina_home=$(echo "$proc_args" | grep -o -E '\-Dcatalina\.home=[^ ]+' | sed 's/-Dcatalina\.home=//')
            local catalina_base
            catalina_base=$(echo "$proc_args" | grep -o -E '\-Dcatalina\.base=[^ ]+' | sed 's/-Dcatalina\.base=//')
            if [ -n "$catalina_base" ] && [ -d "$catalina_base/conf" ] && [ -f "$catalina_base/conf/server.xml" ]; then
                conf_path="$catalina_base/conf"
            elif [ -n "$catalina_home" ] && [ -d "$catalina_home/conf" ] && [ -f "$catalina_home/conf/server.xml" ]; then
                conf_path="$catalina_home/conf"
            fi
        fi
    fi
    # Infer CATALINA_HOME from catalina.sh
    if [ -z "$conf_path" ] && [ -z "${CATALINA_HOME:-}" ]; then
        local catalina_script
        catalina_script=$(command -v catalina.sh 2>/dev/null)
        if [ -n "$catalina_script" ] && [ -f "$catalina_script" ]; then
            CATALINA_HOME=$(dirname "$(dirname "$catalina_script")")
            if [ -d "${CATALINA_HOME}/conf" ] && [ -f "${CATALINA_HOME}/conf/server.xml" ] && [ -f "${CATALINA_HOME}/conf/tomcat-users.xml" ]; then
                conf_path="${CATALINA_HOME}/conf"
            fi
        fi
    fi
    # Search common paths
    if [ -z "$conf_path" ]; then
        for path in \
            "/opt/tomcat/conf" \
            "/usr/local/tomcat/conf" \
            "/var/lib/tomcat7/conf" \
            "/var/lib/tomcat8/conf" \
            "/var/lib/tomcat9/conf" \
            "/var/lib/tomcat10/conf" \
            "/usr/share/tomcat/conf" \
            "/usr/share/tomcat7/conf" \
            "/usr/share/tomcat8/conf" \
            "/usr/share/tomcat9/conf" \
            "/usr/share/tomcat10/conf" \
            "/etc/tomcat/conf" \
            "/etc/tomcat7/conf" \
            "/etc/tomcat8/conf" \
            "/etc/tomcat9/conf" \
            "/etc/tomcat10/conf"; do
            if [ -d "$path" ] && [ -f "$path/server.xml" ] && [ -f "$path/tomcat-users.xml" ]; then
                conf_path="$path"
                break
            fi
        done
    fi
    # Fallback to find command - restricted to common Tomcat roots
    # NOTE: Searching "/opt", "/usr/local", "/usr" is much faster than "find /"
    # which can take minutes on large filesystems. This fallback is only used
    # as a last resort when no configuration is found in common paths.
    if [ -z "$conf_path" ]; then
        local search_roots=("/opt" "/usr/local" "/usr" "/home")
        local found_path=""
        for root in "${search_roots[@]}"; do
            if [ -d "$root" ]; then
                found_path=$(find "$root" -type f -path "*/conf/server.xml" 2>/dev/null | head -n 1)
                if [ -n "$found_path" ]; then
                    break
                fi
            fi
        done
        if [ -n "$found_path" ]; then
            conf_path=$(dirname "$found_path")
            if [ ! -f "$conf_path/tomcat-users.xml" ]; then
                conf_path=""
            fi
        fi
    fi
    if [ -z "$conf_path" ]; then
        echo "ERROR: Could not locate Tomcat configuration directory (server.xml and tomcat-users.xml)." >&2
        exit 1
    fi
    echo "$conf_path"
}

main "$@"
