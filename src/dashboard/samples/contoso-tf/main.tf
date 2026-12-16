# Sample Terraform project with deliberate Well-Architected issues, for the dashboard's IaC review.
# Don't deploy it.

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
}

variable "location" {
  type    = string
  default = "eastus2"
}

variable "sql_admin_password" {
  type      = string
  sensitive = true
}

resource "azurerm_resource_group" "app" {
  name     = "rg-contoso-tf"
  location = var.location
}

resource "azurerm_storage_account" "data" {
  name                            = "stcontosotfdata"
  resource_group_name             = azurerm_resource_group.app.name
  location                        = azurerm_resource_group.app.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_0"
  allow_nested_items_to_be_public = true
}

resource "azurerm_storage_container" "uploads" {
  name                  = "uploads"
  storage_account_id    = azurerm_storage_account.data.id
  container_access_type = "blob"
}

resource "azurerm_key_vault" "app" {
  name                = "kv-contoso-tf"
  location            = azurerm_resource_group.app.location
  resource_group_name = azurerm_resource_group.app.name
  tenant_id           = "00000000-0000-0000-0000-000000000000"
  sku_name            = "standard"
}

resource "azurerm_mssql_server" "app" {
  name                          = "sql-contoso-tf"
  resource_group_name           = azurerm_resource_group.app.name
  location                      = azurerm_resource_group.app.location
  version                       = "12.0"
  administrator_login           = "sqladmin"
  administrator_login_password  = var.sql_admin_password
  minimum_tls_version           = "1.0"
  public_network_access_enabled = true
}

module "network" {
  source              = "./modules/network"
  location            = azurerm_resource_group.app.location
  resource_group_name = azurerm_resource_group.app.name
}
