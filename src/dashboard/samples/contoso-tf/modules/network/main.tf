variable "location" {
  type = string
}

variable "resource_group_name" {
  type = string
}

resource "azurerm_network_security_group" "web" {
  name                = "nsg-contoso-tf-web"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                       = "allow-ssh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}
