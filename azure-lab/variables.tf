variable "azure_location" {
  description = "Azure region to deploy resources"
  type        = string
  default     = "East US"
}

variable "project_name" {
  description = "Project name prefix for all resources"
  type        = string
  default     = "cloudmisclab"
}
