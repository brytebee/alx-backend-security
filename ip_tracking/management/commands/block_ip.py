
# ip_tracking/management/commands/block_ip.py
import os
import django
from django.core.management.base import BaseCommand
from django.core.exceptions import ValidationError
from ip_tracking.models import BlockedIP

class Command(BaseCommand):
    help = 'Block an IP address'
    
    def add_arguments(self, parser):
        parser.add_argument('ip_address', type=str, help='The IP address to block')
        parser.add_argument(
            '--reason',
            type=str,
            help='Reason for blocking the IP address',
            default='Manual block'
        )
    
    def handle(self, *args, **options):
        ip_address = options['ip_address']
        reason = options['reason']
        
        try:
            blocked_ip, created = BlockedIP.objects.get_or_create(
                ip_address=ip_address,
                defaults={'reason': reason}
            )
            
            if created:
                self.stdout.write(
                    self.style.SUCCESS(
                        f'Successfully blocked IP: {ip_address} (Reason: {reason})'
                    )
                )
            else:
                self.stdout.write(
                    self.style.WARNING(
                        f'IP {ip_address} is already blocked'
                    )
                )
                
        except ValidationError as e:
            self.stdout.write(
                self.style.ERROR(f'Invalid IP address: {ip_address}')
            )
        except Exception as e:
            self.stdout.write(
                self.style.ERROR(f'Error blocking IP: {e}')
            )

# Usage: python manage.py block_ip 192.168.1.100 --reason "Suspicious activity"