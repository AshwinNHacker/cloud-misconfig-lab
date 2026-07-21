terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  features {}
}

resource "azurerm_resource_group" "lab" {
  name     = "${var.project_name}-rg"
  location = var.azure_location

  tags = {
    Environment = "lab"
    Purpose     = "cloud-misconfig-lab"
  }
}

# ============ VULNERABLE FUNCTION APP ============
resource "azurerm_storage_account" "lab" {
  name                     = "${var.project_name}sa"
  resource_group_name      = azurerm_resource_group.lab.name
  location                 = azurerm_resource_group.lab.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  # VULNERABILITY: Allow blob anonymous access
  allow_nested_items_to_be_public = true

  tags = {
    Environment = "lab"
  }
}

resource "azurerm_storage_container" "sensitive" {
  name                  = "sensitive-data"
  storage_account_name  = azurerm_storage_account.lab.name
  container_access_type = "blob"  # VULNERABILITY: Public blob access
}

# Sample sensitive data in blob
resource "azurerm_storage_blob" "secrets" {
  name                   = "secrets/credentials.json"
  storage_account_name   = azurerm_storage_account.lab.name
  storage_container_name = azurerm_storage_container.sensitive.name
  type                   = "Block"
  source_content         = jsonencode({
    database = {
      connection_string = "Server=tcp:prod-db.database.windows.net;Database=production;User Id=admin;Password=SuperSecret123!;"
    }
    api_keys = {
      azure_key_vault = "https://prod-vault.vault.azure.net/"
    }
  })
}

# ============ VULNERABLE FUNCTION APP ============
resource "azurerm_service_plan" "lab" {
  name                = "${var.project_name}-plan"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
  os_type             = "Linux"
  sku_name            = "Y1"  # Consumption plan
}

resource "azurerm_linux_function_app" "vulnerable" {
  name                = "${var.project_name}-func"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location

  storage_account_name       = azurerm_storage_account.lab.name
  storage_account_access_key = azurerm_storage_account.lab.primary_access_key
  service_plan_id            = azurerm_service_plan.lab.id

  # VULNERABILITY: Overly permissive managed identity
  identity {
    type = "SystemAssigned"
  }

  site_config {
    application_stack {
      python_version = "3.11"
    }

    # VULNERABILITY: CORS allows all origins
    cors {
      allowed_origins = ["*"]
    }
  }

  app_settings = {
    "FUNCTIONS_WORKER_RUNTIME" = "python"
    "ENVIRONMENT"              = "production"
    # VULNERABILITY: Hardcoded secrets
    "DATABASE_PASSWORD"        = "SuperSecretPassword123!"
    "INTERNAL_API_KEY"         = "sk-lab-azure-key-12345"
  }

  tags = {
    Environment = "lab"
  }
}

# ============ OVERLY PERMISSIVE ROLE ASSIGNMENT ============
# VULNERABILITY: Function App assigned Contributor at subscription level
data "azurerm_subscription" "current" {}

resource "azurerm_role_assignment" "function_contributor" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_linux_function_app.vulnerable.identity[0].principal_id

  # This gives the Function App contributor access to the ENTIRE subscription
}

# ============ VULNERABLE KEY VAULT ============
resource "azurerm_key_vault" "lab" {
  name                       = "${var.project_name}-vault"
  location                   = azurerm_resource_group.lab.location
  resource_group_name        = azurerm_resource_group.lab.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  soft_delete_retention_days = 7
  purge_protection_enabled   = false  # VULNERABILITY: No purge protection

  # VULNERABILITY: Network ACLs allow all
  network_acls {
    default_action = "Allow"
    bypass         = "None"
    ip_rules       = ["0.0.0.0/0"]
  }
}

data "azurerm_client_config" "current" {}

# VULNERABILITY: Overly permissive access policy
resource "azurerm_key_vault_access_policy" "function_app" {
  key_vault_id = azurerm_key_vault.lab.id
  tenant_id    = data.azurerm_client_config.current.tenant_id
  object_id    = azurerm_linux_function_app.vulnerable.identity[0].principal_id

  secret_permissions = ["Get", "List", "Set", "Delete", "Purge", "Recover", "Backup", "Restore"]
  key_permissions    = ["Get", "List", "Create", "Delete", "Update", "Import", "Backup", "Restore", "Recover", "Purge"]
}

# Sample secrets
resource "azurerm_key_vault_secret" "db_password" {
  name         = "database-password"
  value        = "SuperSecretDBPassword123!"
  key_vault_id = azurerm_key_vault.lab.id

  depends_on = [azurerm_key_vault_access_policy.function_app]
}

resource "azurerm_key_vault_secret" "api_key" {
  name         = "external-api-key"
  value        = "sk-live-1234567890abcdef"
  key_vault_id = azurerm_key_vault.lab.id

  depends_on = [azurerm_key_vault_access_policy.function_app]
}

# ============ VULNERABLE NETWORK SECURITY GROUP ============
resource "azurerm_network_security_group" "wide_open" {
  name                = "${var.project_name}-nsg"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  # VULNERABILITY: Allow all inbound from anywhere
  security_rule {
    name                       = "AllowAllInbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  # VULNERABILITY: Allow all outbound
  security_rule {
    name                       = "AllowAllOutbound"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# ============ OUTPUTS ============
output "function_app_name" {
  description = "Name of the vulnerable Function App"
  value       = azurerm_linux_function_app.vulnerable.name
}

output "function_app_url" {
  description = "Default URL of the Function App"
  value       = "https://${azurerm_linux_function_app.vulnerable.name}.azurewebsites.net"
}

output "storage_account_name" {
  description = "Name of the vulnerable storage account"
  value       = azurerm_storage_account.lab.name
}

output "key_vault_name" {
  description = "Name of the vulnerable Key Vault"
  value       = azurerm_key_vault.lab.name
}

output "function_app_principal_id" {
  description = "Principal ID of the Function App managed identity"
  value       = azurerm_linux_function_app.vulnerable.identity[0].principal_id
}
